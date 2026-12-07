//! 不可信云平台模拟服务 + 用户查询端（链路②，运行于 PC）
//!
//! 负责人：C（系统与演示线）
//!
//! 用法：
//!   cloud server --addr 127.0.0.1:9700 --dir ./cloud-data [--device-pk pk.hex]
//!   cloud user  --addr 127.0.0.1:9700 list
//!   cloud user  --addr 127.0.0.1:9700 fetch <id> --sk user_sk.hex --device-pk pk.hex -o out.bin
//!
//! 演示要点（评委看的）：
//!   - 云平台目录里只有密文包与索引，日志全密文 —— "不可信存储方"证据截屏
//!   - 用户端用私钥解封回放 —— 端到端可用证据
//!
//! 说明：密码调用（验签/解封）走 protocol/sm2 接口；sm2 就绪前用
//! --no-verify / --raw 跳过密码步骤，先把存储与传输管线跑通。

use std::env;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::exit;

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        usage();
        exit(2);
    }
    match args[1].as_str() {
        "server" => run_server(&args[2..]),
        "user" => run_user(&args[2..]),
        _ => usage(),
    }
}

fn usage() {
    eprintln!("用法:");
    eprintln!(
        "  cloud server --addr <ip:port> --dir <存储目录> [--device-pk <hex文件>] [--no-verify]"
    );
    eprintln!("  cloud user --addr <ip:port> list");
    eprintln!("  cloud user --addr <ip:port> fetch <id> [--sk <私钥hex文件> --device-pk <hex文件> | --raw] [-o 输出文件]");
    exit(2);
}

/* ---------------- 服务端 ---------------- */

fn opt<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|w| w[0] == name)
        .map(|w| w[1].as_str())
}

fn run_server(args: &[String]) {
    let addr = opt(args, "--addr").unwrap_or("127.0.0.1:9700").to_string();
    let dir = opt(args, "--dir").unwrap_or("cloud-data").to_string();
    let no_verify = args.iter().any(|a| a == "--no-verify");
    let device_pk = opt(args, "--device-pk").map(|p| {
        let hexstr = fs::read_to_string(p).unwrap_or_else(|e| {
            eprintln!("[cloud] 读取设备公钥文件失败 {p}: {e}");
            exit(1);
        });
        let raw = hex::decode(hexstr.trim()).unwrap_or_else(|e| {
            eprintln!("[cloud] 公钥 hex 解析失败: {e}");
            exit(1);
        });
        sm2::PublicKey(raw.try_into().unwrap_or_else(|_| {
            eprintln!("[cloud] 公钥必须是 65 字节（04‖X‖Y）");
            exit(1);
        }))
    });
    if device_pk.is_none() && !no_verify {
        eprintln!("[cloud] 警告：未提供 --device-pk，等同于 --no-verify（仅用于管线调试）");
    }

    fs::create_dir_all(&dir).expect("创建存储目录失败");
    let listener = TcpListener::bind(&addr).expect("监听失败");
    println!("[cloud] 云平台监听 {addr}，存储目录 {dir}");

    for stream in listener.incoming() {
        match stream {
            Ok(s) => {
                let d = dir.clone();
                let pk = device_pk.clone();
                std::thread::spawn(move || handle_conn(s, &d, pk.as_ref()));
            }
            Err(e) => eprintln!("[cloud] 连接错误: {e}"),
        }
    }
}

fn handle_conn(mut s: TcpStream, dir: &str, device_pk: Option<&sm2::PublicKey>) {
    let mut cmd = String::new();
    // 读第一行命令
    let mut byte = [0u8; 1];
    loop {
        match s.read(&mut byte) {
            Ok(0) => return,
            Ok(_) => {
                if byte[0] == b'\n' {
                    break;
                }
                cmd.push(byte[0] as char);
            }
            Err(_) => return,
        }
    }
    // split_whitespace 已跳过首尾空白并按空白串切分，无需再 trim
    let parts: Vec<&str> = cmd.split_whitespace().collect();
    match parts.as_slice() {
        ["STORE"] => store(&mut s, dir, device_pk),
        ["LIST"] => list(&mut s, dir),
        ["FETCH", id] => fetch(&mut s, dir, id),
        _ => {
            let _ = s.write_all(b"ERR unknown command\n");
        }
    }
}

fn store(s: &mut TcpStream, dir: &str, device_pk: Option<&sm2::PublicKey>) {
    // 并发 STORE 用进程级锁串行化 next_id+落盘，避免同 id 覆盖。
    static STORE_LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
    let _guard = STORE_LOCK
        .get_or_init(|| std::sync::Mutex::new(()))
        .lock()
        .unwrap();
    let mut len_buf = [0u8; 8];
    if s.read_exact(&mut len_buf).is_err() {
        return;
    }
    let n = u64::from_le_bytes(len_buf) as usize;
    let mut buf = vec![0u8; n];
    if s.read_exact(&mut buf).is_err() {
        return;
    }
    let Some(pkg) = protocol::UplinkPackage::decode(&buf) else {
        let _ = s.write_all(b"ERR bad package\n");
        return;
    };
    // 验设备签名。负载必须取 protocol::uplink_signed_payload（= wrapped_key ‖ ciphertext），
    // 不能只验 ciphertext：否则攻击者可替换 wrapped_key 让合法用户解不开包。
    // 云平台没有用户私钥，仍无法解密——这正是"不可信存储方"的演示要点。
    if let Some(pk) = device_pk {
        let payload = protocol::uplink_signed_payload(&pkg);
        if !sm2::verify(pk, &payload, &sm2::Signature(pkg.device_sig)) {
            eprintln!("[cloud] 包签名校验失败，拒绝存储");
            let _ = s.write_all(b"ERR bad signature\n");
            return;
        }
        println!("[cloud] 设备签名校验通过（云平台仅能验签，无法解密）");
    }
    let id = next_id(dir);
    let path = format!("{dir}/pkg-{id:06}.bin");
    fs::write(&path, &buf).expect("写包失败");
    println!(
        "[cloud] 存储 pkg-{id:06}（{} 字节：封装密钥 {}B + 密文 {}B + 签名 64B）——云平台只见密文",
        n,
        pkg.wrapped_key.len(),
        pkg.ciphertext.len()
    );
    let _ = s.write_all(format!("OK {id:06}\n").as_bytes());
}

fn next_id(dir: &str) -> u64 {
    let mut max = 0u64;
    if let Ok(rd) = fs::read_dir(dir) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if let Some(num) = name
                .strip_prefix("pkg-")
                .and_then(|s| s.strip_suffix(".bin"))
            {
                if let Ok(v) = num.parse::<u64>() {
                    max = max.max(v);
                }
            }
        }
    }
    max + 1
}

fn list(s: &mut TcpStream, dir: &str) {
    let mut out = String::new();
    if let Ok(rd) = fs::read_dir(dir) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if name.starts_with("pkg-") {
                let size = e.metadata().map(|m| m.len()).unwrap_or(0);
                out.push_str(&format!("{name} {size}B\n"));
            }
        }
    }
    if out.is_empty() {
        out.push_str("(empty)\n");
    }
    let _ = s.write_all(out.as_bytes());
}

fn fetch(s: &mut TcpStream, dir: &str, id: &str) {
    let path = format!("{dir}/pkg-{id}.bin");
    match fs::read(&path) {
        Ok(buf) => {
            let _ = s.write_all(&(buf.len() as u64).to_le_bytes());
            let _ = s.write_all(&buf);
        }
        Err(_) => {
            let _ = s.write_all(&0u64.to_le_bytes());
        }
    }
}

/* ---------------- 用户端 ---------------- */

fn run_user(args: &[String]) {
    let addr = opt(args, "--addr").unwrap_or("127.0.0.1:9700").to_string();
    // 分离位置参数与带值的选项
    let flags_with_value = ["--addr", "--sk", "--device-pk", "-o"];
    let mut positional: Vec<&str> = Vec::new();
    let mut skip = false;
    for a in args {
        if skip {
            skip = false;
            continue;
        }
        if flags_with_value.contains(&a.as_str()) {
            skip = true;
            continue;
        }
        if !a.starts_with('-') {
            positional.push(a);
        }
    }
    match positional.first().copied() {
        Some("list") => {
            let mut s = TcpStream::connect(&addr).unwrap_or_else(|e| {
                eprintln!("[user] 连接云平台失败 {addr}: {e}");
                exit(1);
            });
            s.write_all(b"LIST\n").unwrap();
            let mut out = String::new();
            s.read_to_string(&mut out).unwrap();
            print!("{out}");
        }
        Some("fetch") => {
            let id = positional
                .get(1)
                .copied()
                .expect("fetch 需要包 id，如 000001");
            let mut s = TcpStream::connect(&addr).unwrap_or_else(|e| {
                eprintln!("[user] 连接云平台失败 {addr}: {e}");
                exit(1);
            });
            s.write_all(format!("FETCH {id}\n").as_bytes()).unwrap();
            let mut len_buf = [0u8; 8];
            s.read_exact(&mut len_buf).unwrap();
            let n = u64::from_le_bytes(len_buf) as usize;
            if n == 0 {
                eprintln!("包 {id} 不存在");
                exit(1);
            }
            let mut buf = vec![0u8; n];
            s.read_exact(&mut buf).unwrap();
            let pkg = match protocol::UplinkPackage::decode(&buf) {
                Some(p) => p,
                None => {
                    eprintln!("[user] 包解码失败（数据损坏或版本不匹配）");
                    exit(1);
                }
            };

            let raw = args.iter().any(|a| a == "--raw");
            let out_data: Vec<u8> = if raw {
                println!("[user] --raw 模式：仅取回密文包（{} 字节）", n);
                buf
            } else {
                let sk_path = opt(args, "--sk").unwrap_or_else(|| {
                    eprintln!("[user] 需要 --sk <用户私钥hex文件> 或 --raw");
                    exit(2);
                });
                let pk_path = opt(args, "--device-pk").unwrap_or_else(|| {
                    eprintln!("[user] 需要 --device-pk 验设备签名");
                    exit(2);
                });
                let sk_hex = fs::read_to_string(sk_path).unwrap_or_else(|e| {
                    eprintln!("[user] 读私钥失败 {sk_path}: {e}");
                    exit(1);
                });
                let sk_raw = hex::decode(sk_hex.trim()).unwrap_or_else(|e| {
                    eprintln!("[user] 私钥 hex 解析失败: {e}");
                    exit(1);
                });
                let sk_arr: [u8; 32] = sk_raw.try_into().unwrap_or_else(|_| {
                    eprintln!("[user] 私钥必须 32 字节");
                    exit(1);
                });
                let sk = sm2::PrivateKey(sk_arr);
                let pk_hex = fs::read_to_string(pk_path).unwrap_or_else(|e| {
                    eprintln!("[user] 读公钥失败 {pk_path}: {e}");
                    exit(1);
                });
                let pk_raw = hex::decode(pk_hex.trim()).unwrap_or_else(|e| {
                    eprintln!("[user] 公钥 hex 解析失败: {e}");
                    exit(1);
                });
                let pk_arr: [u8; 65] = pk_raw.try_into().unwrap_or_else(|_| {
                    eprintln!("[user] 公钥必须 65 字节（04‖X‖Y）");
                    exit(1);
                });
                let pk = sm2::PublicKey(pk_arr);
                match protocol::link2_unpack(&sk, &pk, &pkg) {
                    Some(data) => data,
                    None => {
                        eprintln!("[user] 解封失败（签名不符、密钥不对或密文损坏）");
                        exit(1);
                    }
                }
            };
            let out = opt(args, "-o")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("out.bin"));
            fs::write(&out, &out_data).expect("写出失败");
            println!("[user] 已写出 {}（{} 字节）", out.display(), out_data.len());
        }
        _ => usage(),
    }
}
