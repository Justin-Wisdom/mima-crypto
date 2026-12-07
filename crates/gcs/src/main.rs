//! 地面站模拟器（链路①对端：解密监听 + 攻击自测 + C2 命令上行）
//!
//! 负责人：C（系统与演示线）
//!
//! 用法：
//!   gcs listen --sk gcs_sk.hex --peer-pk device_pk.hex \
//!              [--addr 0.0.0.0:9600] [--auth 0.0.0.0:9601] \
//!              [--qgc udpout:127.0.0.1:14551] [--selftest-attacks] [--count 0] \
//!              [--qgc-in udpin:0.0.0.0:14550] [--pi-cmd 127.0.0.1:9602]
//!
//! 攻击自测（--selftest-attacks）：握手后先执行三项注入测试——
//! 重放（重复包）、篡改（改 1 字节密文）、伪造（随机字节），预期全部拒绝。
//!
//! C2 命令通道（--qgc-in）：接收 QGC/看板下发的 MAVLink 命令帧，
//! 用同一 link1 会话加密后经 --pi-cmd 发给机载 terminal（缺省则从
//! 遥测来源自动学习终端 IP，端口 9602）。

use mavlink::common::MavMessage;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::process::exit;
use std::sync::{Arc, Mutex};

fn opt(args: &[String], name: &str, default: &str) -> String {
    args.windows(2)
        .find(|w| w[0] == name)
        .map(|w| w[1].clone())
        .unwrap_or_else(|| default.to_string())
}

/// 密钥文件路径净化：仅取文件名拼到当前工作目录，canonicalize 解析后
/// 校验结果必须仍在工作目录内（starts_with 包含校验），任何越界形态直接拒绝。
fn key_path(path: &str) -> std::path::PathBuf {
    // 基目录也必须 canonicalize：Windows 上 fs::canonicalize 返回 \\?\ 前缀的
    // UNC 路径，若 base 不规范化，starts_with 包含校验会把合法路径误判越界。
    let base_raw = std::env::current_dir().unwrap_or_default();
    let base = std::fs::canonicalize(&base_raw).unwrap_or(base_raw);
    let name = std::path::Path::new(path)
        .file_name()
        .unwrap_or_default();
    let candidate = base.join(name);
    match std::fs::canonicalize(&candidate) {
        Ok(p) if p.starts_with(&base) => {
            let n = p.file_name().and_then(|x| x.to_str()).unwrap_or("");
            if n.ends_with("_sk.hex") || n.ends_with("_pk.hex") {
                p
            } else {
                eprintln!("[gcs] 密钥文件名不符合白名单（*_sk.hex / *_pk.hex）: {n}");
                exit(2);
            }
        }
        _ => {
            eprintln!("[gcs] 拒绝越界密钥路径: {path}");
            exit(2);
        }
    }
}

fn load_sk(path: &str) -> sm2::PrivateKey {
    let s = fs::read_to_string(key_path(path)).unwrap_or_else(|e| {
        eprintln!("[gcs] 读取私钥失败 {path}: {e}");
        exit(1);
    });
    let raw = hex::decode(s.trim()).unwrap_or_else(|e| {
        eprintln!("[gcs] 私钥 hex 解析失败: {e}");
        exit(1);
    });
    sm2::PrivateKey(raw.try_into().unwrap_or_else(|_| {
        eprintln!("[gcs] 私钥必须 32 字节");
        exit(1);
    }))
}

fn load_pk(path: &str) -> sm2::PublicKey {
    let s = fs::read_to_string(key_path(path)).unwrap_or_else(|e| {
        eprintln!("[gcs] 读取公钥失败 {path}: {e}");
        exit(1);
    });
    let raw = hex::decode(s.trim()).unwrap_or_else(|e| {
        eprintln!("[gcs] 公钥 hex 解析失败: {e}");
        exit(1);
    });
    sm2::PublicKey(raw.try_into().unwrap_or_else(|_| {
        eprintln!("[gcs] 公钥必须 65 字节（04‖X‖Y）");
        exit(1);
    }))
}

/// 攻击自测：重放/篡改/伪造三类注入，必须全部被拒绝
fn selftest_attacks(sk: &sm2::PrivateKey, peer_pk: &sm2::PublicKey) {
    println!("[gcs] ==== 攻击自测开始 ====");
    let mut rng = |buf: &mut [u8]| getrandom::getrandom(buf).expect("OS RNG 不可用");
    // 确定性静态协商：tx/rx 两侧派生相同会话密钥
    let mut tx = protocol::link1_handshake(sk, peer_pk, &mut rng).expect("握手失败");
    let mut rx = protocol::link1_handshake(sk, peer_pk, &mut rng).expect("握手失败");
    let pkt = protocol::link1_seal(&mut tx, b"selftest-mavlink-frame");

    // 基线：合法包第一次必须被接受
    assert!(
        protocol::link1_open(&mut rx, &pkt).is_some(),
        "合法包必须接受"
    );
    println!("[gcs] 基线检查通过：合法包被接受");

    // 重放：同一包再次送入
    let replay = protocol::link1_open(&mut rx, &pkt).is_none();
    println!(
        "[gcs] 重放攻击（重复包）  : {}",
        if replay {
            "已拒绝 ✓"
        } else {
            "未拦截 ✗"
        }
    );

    // 篡改：翻转密文一个字节
    let mut bad = pkt.clone();
    let mid = bad.len() / 2;
    bad[mid] ^= 1;
    let tamper = protocol::link1_open(&mut rx, &bad).is_none();
    println!(
        "[gcs] 篡改攻击（改密文）  : {}",
        if tamper {
            "已拒绝 ✓"
        } else {
            "未拦截 ✗"
        }
    );

    // 伪造：随机字节
    let mut forge = vec![0u8; pkt.len()];
    getrandom::getrandom(&mut forge).unwrap();
    let forged = protocol::link1_open(&mut rx, &forge).is_none();
    println!(
        "[gcs] 伪造攻击（随机包）  : {}",
        if forged {
            "已拒绝 ✓"
        } else {
            "未拦截 ✗"
        }
    );

    if replay && tamper && forged {
        println!("[gcs] ==== 攻击自测全部通过（拦截率 3/3） ====");
    } else {
        eprintln!("[gcs] ==== 攻击自测存在未拦截项，请检查协议层 ====");
        exit(1);
    }
}

fn describe(msg: &MavMessage) -> String {
    match msg {
        MavMessage::HEARTBEAT(_) => "HEARTBEAT".to_string(),
        MavMessage::GLOBAL_POSITION_INT(p) => format!(
            "GLOBAL_POSITION_INT lat={:.6} lon={:.6} alt={:.1}m rel={:.1}m hdg={:.1} vx={} vy={} vz={}",
            p.lat as f64 / 1e7,
            p.lon as f64 / 1e7,
            p.alt as f64 / 1000.0,
            p.relative_alt as f64 / 1000.0,
            p.hdg as f64 / 100.0,
            p.vx,
            p.vy,
            p.vz
        ),
        MavMessage::ATTITUDE(a) => format!(
            "ATTITUDE roll={:.2} pitch={:.2} yaw={:.2}",
            a.roll, a.pitch, a.yaw
        ),
        MavMessage::SYS_STATUS(s) => format!(
            "SYS_STATUS battery={}mV {}%",
            s.voltage_battery, s.battery_remaining
        ),
        MavMessage::COMMAND_ACK(a) => format!(
            "COMMAND_ACK cmd={:?} result={:?}",
            a.command, a.result
        ),
        other => {
            let d = format!("{other:?}");
            d.chars().take(48).collect()
        }
    }
}

/// 取 MAVLink 消息类型名（枚举变体名，供命令日志使用）
fn msg_name(msg: &MavMessage) -> String {
    let d = format!("{msg:?}");
    d.split('(').next().unwrap_or(&d).to_string()
}

/// MAVLink v2 帧序列化为字节（与 terminal serialize_frame 同口径）
fn serialize_frame(header: mavlink::MavHeader, msg: &MavMessage) -> Vec<u8> {
    let mut raw = mavlink::MAVLinkV2MessageRaw::new();
    raw.serialize_message(header, msg);
    let len = 1 + 9 + raw.payload_length() as usize + 2;
    raw.raw_bytes()[..len].to_vec()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    const USAGE: &str = "用法: gcs listen --sk <私钥hex> --peer-pk <对端公钥hex> [--addr 0.0.0.0:9600] [--auth 0.0.0.0:9601] [--qgc udpout:127.0.0.1:14551] [--qgc-in udpin:0.0.0.0:14550] [--pi-cmd 127.0.0.1:9602] [--selftest-attacks] [--count 0]";
    if args.iter().any(|a| a == "--help" || a == "-h") {
        eprintln!("{USAGE}");
        eprintln!("说明: --selftest-attacks 为离线自测（握手前执行），无需终端在线；--count N 为收到 N 条解密帧后退出（0=常驻，含 HEARTBEAT 在内计数，ATTITUDE/GLOBAL_POSITION_INT/SYS_STATUS/COMMAND_ACK 才逐条打印）；--qgc-in 接收 QGC/看板命令并经 C2 通道加密下发，--pi-cmd 为终端命令地址（缺省从遥测来源学习 IP）");
        exit(0);
    }
    if args.len() < 2 || args[1] != "listen" {
        eprintln!("{USAGE}");
        exit(2);
    }
    let args = &args[2..];
    let sk = load_sk(&opt(args, "--sk", "gcs_sk.hex"));
    let peer_pk = load_pk(&opt(args, "--peer-pk", "device_pk.hex"));
    let addr = opt(args, "--addr", "0.0.0.0:9600");
    let auth = opt(args, "--auth", "0.0.0.0:9601");
    let qgc = opt(args, "--qgc", "");
    let qgc_in = opt(args, "--qgc-in", "");
    let pi_cmd = opt(args, "--pi-cmd", "");
    let count: u64 = opt(args, "--count", "0").parse().unwrap_or(0);
    let selftest = args.iter().any(|a| a == "--selftest-attacks");

    // 1) link1 握手
    let mut rng = |buf: &mut [u8]| getrandom::getrandom(buf).expect("OS RNG 不可用");
    let session =
        protocol::link1_handshake(&sk, &peer_pk, &mut rng).expect("link1 握手失败（对端公钥非法）");
    println!("[gcs] link1 密钥协商完成");

    // 离线自测：纯协议层注入测试，无需终端在线，放在 TCP accept 之前，
    // 避免单起 gcs 时卡在“等待终端认证”而看不到 3/3 结果。
    if selftest {
        selftest_attacks(&sk, &peer_pk);
    }

    // 2) 双向认证（TCP 监听，与终端交换挑战应答签名）
    // 注意：认证跑在后台线程，主线程直接进入 UDP 解密循环、不阻塞等终端。
    // 这样 gcs 重启后，已在飞的终端包（同静态密钥、序号前跳）会直接推进
    // 窗口被接受；终端（重）连时再做挑战应答并归零窗口。未认证前解密也
    // 安全：会话密钥本身已绑定双方身份，认证补的是新鲜性与双向确认。
    let listener = TcpListener::bind(&auth).unwrap_or_else(|e| {
        eprintln!("[gcs] 认证端口监听失败 {auth}: {e}");
        exit(1);
    });
    println!("[gcs] 等待终端认证连接（{auth}）…");

    // 允许终端（重）连：认证端口持续监听，每次连接重新握手并替换会话，
    // 使两端序号与抗重放窗口归零。否则终端重启后序号从 0 开始，
    // 会被上一会话已推进的接收窗口全部判为重放而拒绝。
    // 同理 gcs 重启后也不再卡等：旧终端的大序号包可直接推进新窗口。
    let session = Arc::new(Mutex::new(session));
    {
        let session = Arc::clone(&session);
        let peer_pk = peer_pk.clone();
        std::thread::spawn(move || {
            let mut first = true;
            for stream in listener.incoming() {
                let mut tcp = match stream {
                    Ok(t) => t,
                    Err(e) => {
                        eprintln!("[gcs] 认证连接错误: {e}");
                        continue;
                    }
                };
                let peer = tcp.peer_addr().map(|a| a.to_string()).unwrap_or_default();
                if first {
                    first = false;
                    println!("[gcs] 终端已连接: {peer}");
                } else {
                    println!("[gcs] 终端重连: {peer}");
                }
                let mut peer_hello = [0u8; 80];
                if tcp.read_exact(&mut peer_hello).is_err() {
                    eprintln!("[gcs] 读取终端认证消息失败");
                    continue;
                }
                let mut rng = |buf: &mut [u8]| getrandom::getrandom(buf).expect("OS RNG 不可用");
                let fresh = match protocol::link1_handshake(&sk, &peer_pk, &mut rng) {
                    Some(s) => s,
                    None => {
                        eprintln!("[gcs] 重连握手失败（对端公钥非法）");
                        continue;
                    }
                };
                let mut hello = Vec::with_capacity(80);
                hello.extend_from_slice(fresh.local_nonce());
                hello.extend_from_slice(&fresh.local_auth().0);
                if tcp.write_all(&hello).is_err() {
                    eprintln!("[gcs] 发送认证消息失败");
                    continue;
                }
                let mut peer_nonce = [0u8; 16];
                peer_nonce.copy_from_slice(&peer_hello[..16]);
                let mut peer_sig = [0u8; 64];
                peer_sig.copy_from_slice(&peer_hello[16..]);
                if !fresh.verify_peer_auth(&peer_nonce, &sm2::Signature(peer_sig)) {
                    eprintln!("[gcs] 终端身份认证失败，拒绝本次连接");
                    continue;
                }
                println!("[gcs] 双向身份认证通过（SM2 挑战应答，重连）");
                *session.lock().unwrap() = fresh;
            }
        });
    }

    // 3) 解密监听主循环
    let sock = Arc::new(UdpSocket::bind(&addr).expect("UDP 监听失败"));
    let qgc_conn = if qgc.is_empty() {
        None
    } else {
        Some(mavlink::connect::<MavMessage>(&qgc).expect("QGC 转发连接失败"))
    };
    println!("[gcs] 解密监听 {addr} 开始…");

    // C2 命令上行：QGC/看板 → link1 加密 → terminal --cmd（9602）
    // 终端地址：--pi-cmd 显式给定；否则从遥测来源自动学习（取来源 IP + 9602 端口）
    let pi_learned: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));
    if !qgc_in.is_empty() {
        let qgc_bind = qgc_in.strip_prefix("udpin:").unwrap_or(&qgc_in).to_string();
        let qgc_sock = UdpSocket::bind(&qgc_bind).unwrap_or_else(|e| {
            eprintln!("[gcs] QGC 命令端口绑定失败 {qgc_bind}: {e}");
            exit(1);
        });
        let send_sock = Arc::clone(&sock);
        let session = Arc::clone(&session);
        let pi_learned = Arc::clone(&pi_learned);
        std::thread::spawn(move || {
            println!("[gcs] C2 命令通道监听 {qgc_bind}（下行加密发往 terminal:9602）");
            let mut buf = [0u8; 2048];
            loop {
                let (len, _) = match qgc_sock.recv_from(&mut buf) {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!("[gcs] QGC 命令接收错误: {e}");
                        continue;
                    }
                };
                let dst = if !pi_cmd.is_empty() {
                    pi_cmd.clone()
                } else {
                    match *pi_learned.lock().unwrap() {
                        Some(a) => a.to_string(),
                        None => {
                            eprintln!("[gcs] 命令目标未知（尚无遥测来源，且未指定 --pi-cmd），丢弃");
                            continue;
                        }
                    }
                };
                // 一个数据报可能多帧，逐帧加密下发
                let mut pr = mavlink::peek_reader::PeekReader::new(&buf[..len]);
                loop {
                    match mavlink::read_v2_msg::<MavMessage, _>(&mut pr) {
                        Ok((header, msg)) => {
                            let raw = serialize_frame(header, &msg);
                            let packet = {
                                let mut s = session.lock().unwrap();
                                protocol::link1_seal(&mut s, &raw)
                            };
                            match send_sock.send_to(&packet, &dst) {
                                Ok(_) => println!(
                                    "[gcs] 收到 QGC 命令 {}，已加密发往 {dst}",
                                    msg_name(&msg)
                                ),
                                Err(e) => eprintln!("[gcs] 命令发送失败: {e}"),
                            }
                        }
                        Err(_) => break,
                    }
                }
            }
        });
    }

    let mut n: u64 = 0;
    let mut buf = [0u8; 2048];
    loop {
        let (len, from) = match sock.recv_from(&mut buf) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("[gcs] UDP 接收错误: {e}");
                continue;
            }
        };
        let packet = &buf[..len];
        let opened = {
            let mut s = session.lock().unwrap();
            protocol::link1_open(&mut s, packet)
        };
        match opened {
            Some(frame) => {
                // Only authenticated telemetry may change the command destination.
                *pi_learned.lock().unwrap() = Some(SocketAddr::new(from.ip(), 9602));
                let mut pr = mavlink::peek_reader::PeekReader::new(&frame[..]);
                match mavlink::read_v2_msg::<MavMessage, _>(&mut pr) {
                    Ok((header, msg)) => {
                        n += 1;
                        if n == 1 {
                            println!(
                                "[gcs] 首条密文包（{} 字节）: {}…",
                                len,
                                hex::encode(&packet[..32.min(len)])
                            );
                            println!("[gcs] 解密成功，明文 MAVLink 帧 {} 字节", frame.len());
                        }
                        // HEARTBEAT 等非关键帧也计入 --count，每 10 条给一个总数进度，
                        // 避免“只看到 ATTITUDE、count 却涨了”的误解。
                        if n.is_multiple_of(10) {
                            println!("[gcs] 已解密 {n} 条（含 HEARTBEAT 等全类型）");
                        }
                        if matches!(
                            msg,
                            MavMessage::GLOBAL_POSITION_INT(_)
                                | MavMessage::ATTITUDE(_)
                                | MavMessage::SYS_STATUS(_)
                                | MavMessage::COMMAND_ACK(_)
                        ) || n.is_multiple_of(100)
                        {
                            println!("[gcs] #{n} from {from}: {}", describe(&msg));
                        }
                        if let Some(conn) = &qgc_conn {
                            let _ = conn.send(&header, &msg);
                        }
                        if count > 0 && n >= count {
                            println!("[gcs] 达到 --count {count}，退出");
                            break;
                        }
                    }
                    Err(e) => eprintln!("[gcs] 解密成功但 MAVLink 解析失败: {e:?}"),
                }
            }
            None => {
                let (seq_txt, win) = {
                    let s = session.lock().unwrap();
                    let seq_txt = match protocol::Link1Session::peek_seq(packet) {
                        Some(q) => q.to_string(),
                        None => "短包".to_string(),
                    };
                    (seq_txt, s.recv_highest_seq())
                };
                eprintln!("[gcs] ⚠ 非法报文被拒绝（{len} 字节，来自 {from}，seq={seq_txt}，窗口最高={win}）——可能是重放/篡改/伪造")
            }
        }
    }
}

#[cfg(test)]
mod c2_command_tests {
    use super::{serialize_frame, MavMessage};

    #[test]
    fn qgc_in_parses_and_reemits_command_int_goto() {
        // Fixture from webviz/c2link.py: COMMAND_INT / DO_REPOSITION,
        // MAV_FRAME_GLOBAL_INT, coordinates scaled by 1e7, AMSL altitude 33 m.
        let frame = hex::decode(
            "fd21000000ffbe4b0000000080bf0000803f000000000000c07ff0bc191bf07309d400000442c0000101059118",
        )
        .unwrap();
        let mut reader = mavlink::peek_reader::PeekReader::new(frame.as_slice());
        let (header, message) =
            mavlink::read_v2_msg::<MavMessage, _>(&mut reader).expect("valid COMMAND_INT frame");
        assert!(matches!(message, MavMessage::COMMAND_INT(_)));
        assert_eq!(serialize_frame(header, &message), frame);
    }
}
