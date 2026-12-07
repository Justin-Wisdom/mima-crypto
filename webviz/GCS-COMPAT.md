# 电脑 / Pi / 基站控制兼容修正

基站源码基准：`Penny0209/a1-36-drone-crypto` 的 `feat/gcs-station`，提交 `9bb35c6`。
基站修改工作副本位于本机临时目录 `a136-gcs-station-audit`；未提交、未推送。
现场基站可能有未提交改动，部署时应合并保留，不能将公开分支当现场完整状态。

## 统一接口

| 项目 | 约定 |
|---|---|
| 模拟器 | [private-ip]:14570，同时向本机看板和 Pi 发遥测 |
| Pi 明文输入 | UDP14550，配置 `--sitl-peer [private-ip]:14570` |
| Pi 认证 | 到基站[private-ip]:9601/TCP，保留SM2认证 |
| 加密遥测 | Pi → 基站[private-ip]:9600/UDP |
| 加密命令 | 基站 → Pi[private-ip]:9602/UDP，再返回模拟器14570 |
| 定点 | MAV_CMD_DO_REPOSITION=192，COMMAND_INT=75，x/y为度×1e7整数 |
| 179 | DO_SET_HOME，不作为定点命令兼容别名 |
| 定点高度 | 基站使用GLOBAL_RELATIVE_ALT_INT=6，单位米 |
| 起飞高度 | COMMAND_LONG NAV_TAKEOFF=22的p7是海拔；从新鲜遥测算Home海拔后加相对目标高度 |
| yaw | ATTITUDE/程序内用弧度，DO_REPOSITION参数4线上用度 |
| 姿态 | 先将N/E速度换算到机体系前/右，再生成pitch/roll |

基站 `/api/c2` 的 `ok:true`/`sent:true` 仅表示UDP投递成功，`accepted:null`；
是否接受看COMMAND_ACK，是否运动看后续遥测。没有新鲜位置遥测时拒绝猜测高度。
Pi只从有效MAVLink帧学习回控来源；配置固定来源后不接受其他模拟源。
基站只有通过GCM认证的遥测才能更新自动学习的Pi命令地址。

## 基站部署

交付文件：`gcs-station-compat.patch`（8个文件的差异，含2个新增测试；
SHA256 `1820CA0447EB0966CAA3E873992134607994CBAEBDFA9C6DEDC3FF427BFCA2B5`）
及 `gcs-station-compat.zip`（6个修改文件：`webviz/c2link.py`、`webviz/server.py`、
`webviz/drone_bridge.py`、`webviz/vfc.py`、`crates/gcs/src/main.rs`、
`crates/terminal/src/main.rs`；2个新增测试：`webviz/test_c2link.py`、`webviz/test_c2_server.py`）。
没有包含密钥、日志或构建产物。

先在 `feat/gcs-station` 工作副本检查补丁与现场差异，再合并：

```bash
git apply --check gcs-station-compat.patch
git apply gcs-station-compat.patch
# ZIP中的新增测试放入webviz后：
python -m unittest discover -s webviz -p "test_*.py"
cargo build --release -p gcs
```

重启基站已有看板/GCS时保留密钥和监听配置。GCS应包含：

```text
gcs listen --sk gcs_sk.hex --peer-pk device_pk.hex --addr 0.0.0.0:9600 --auth 0.0.0.0:9601 --qgc-in udpin:127.0.0.1:14550 --pi-cmd [private-ip]:9602
```

看板 `--c2` 地址应与 `--qgc-in` 一致；保留现场用于回传遥测的 `--qgc` 和日志参数。
重启GCS后重新认证Pi，不跳过认证或清除重放检查来解决序号问题。

## 基站飞行轨迹底图（与无人机模拟「飞行地图」一致）

需求：把基站「飞行轨迹」的背景换成与无人机模拟「飞行地图」同款的 2D 校园俯视图。

原因：基站 `webviz/gcs.html` 没有加载 `webviz/campus.js`，`webviz/track.js` 用的是自带的
`drawCampusBase`（半透明叠加在雷达网格上，且仅在飞机距华中科技大学校园中心 < 2500 m 时才画）；
无人机模拟 `webviz/flight.js` 用的是 `campus.js` 的 `drawCampusMap`（始终画在最底层）。
两者坐标系一致（原点=起点/校园原点，x=东、z=南，画布上北 = -z），校园是静态 OSM 地理数据、
不走加密链路，因此可直接复用同一渲染函数。

改动（2 个文件）：
- `webviz/gcs.html`：在 `hust-data.js` 之后、`app.js` 之前新增 `<script src="/campus.js"></script>`。
- `webviz/track.js`：删除 `trkCampusTransform`/`drawCampusBase`；在绘图区 clip 内、起点十字之前
  调用 `drawCampusMap(ctx,sx,sy,pw/spanE)`（与 `flight.js` 同款、始终绘制）。无遥测时以校园
  `HUST_MAP.bounds` 作为默认视野（整幅校园作底图），有遥测后按轨迹自适应；HUD/网格/点击 goto
  逻辑不变。

交付：`gcs-station-track-map.patch`（2 文件差异，
SHA256 `28B53D05071B38B150F213557BD89D2E436764BA58FC2AFEE14A83816D7D66EA`）
及 `gcs-station-track-map.zip`（`webviz/gcs.html`、`webviz/track.js`，
SHA256 `073AEF8FB8583FA8B2BEB12D263DF8790667001A89BF9FFA2092A92DCA347402`）。

部署（在基站 `feat/gcs-station` 工作副本）：

```bash
git apply --check gcs-station-track-map.patch
git apply gcs-station-track-map.patch     # 或解压 zip 覆盖 webviz/gcs.html、webviz/track.js
```

纯前端文件，无需重新编译 GCS；刷新基站看板页面即可（`campus.js`/`hust-data.js` 已在 webviz 内）。
因基站无远程登录，改动需用户在基站工作副本合并后生效。

## 验证与实际部署状态

- 本机Python26项回归、16组Three.js姿态几何验证通过。
- 基站工作副本Python22项回归通过，GCS/terminal `cargo check`通过。
- `python tools/check_gcs_compat.py --gcs-source <基站工作副本>` 已验证实际UDP帧、
  pymavlink解码、两个模型执行、起飞AMSL与yaw单位。
- Pi新版terminal（`--sitl-peer [private-ip]:14570 --cmd 0.0.0.0:9602`）已编译部署。
  部署切换时 `.220:9601` 一度No route to host，自动重试后已重连双认证成功，
  日志确认“首条加密遥测已发出”并持续转发（电脑→Pi明文、Pi→.220密文）。
- 本机VFC姿态修正已热部署（保留位置/高度，pid变化）：实机点动验证
  前进 peak pitch=-0.15rad（低头）、右移 peak roll=+0.15rad（右倾），
  且随body朝向（yaw不变）成立，回中后姿态归零。
- 基站现场没有远程登录方式，此处不宣称`.220`已安装修改或三端现场验收已完成；
  `.220`恢复在线说明基站进程在运行，但补丁仍需用户在基站工作副本上合并、构建、重启。
