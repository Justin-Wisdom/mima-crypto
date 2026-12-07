//! 生成演示用 SM2 密钥对并写出 hex 文件
//!
//! 用法：cargo run -p sm2 --example genkeys -- <名称>
//! 产出：<名称>_sk.hex（32 字节私钥）、<名称>_pk.hex（65 字节公钥）
//!
//! 说明：仅用于开发/演示环境（设备预置密钥的模拟）。
//! 匿名纪律：密钥文件名与内容不含任何个人信息。

use std::fs;

fn main() {
    let name = std::env::args().nth(1).expect("用法: genkeys <名称>");
    let mut rng = |buf: &mut [u8]| getrandom::getrandom(buf).expect("OS RNG 不可用");
    let (sk, pk) = sm2::keygen(&mut rng);
    fs::write(format!("{name}_sk.hex"), hex::encode(sk.0)).expect("写私钥失败");
    fs::write(format!("{name}_pk.hex"), hex::encode(pk.0)).expect("写公钥失败");
    println!("已生成 {name}_sk.hex / {name}_pk.hex");
}
