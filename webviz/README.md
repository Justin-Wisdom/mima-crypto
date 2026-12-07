# webviz · A1-36 可视化看板

本地网页看板，三个标签页：

- **实时监控（六幕）**：跟随运行时日志，实时显示 ①SM2 双向认证 ②加密遥测链路 ③视频上云 ④用户回放 ⑤攻击拦截 ⑥抓包密文视图。
- **飞行视图（3D）**：three.js 渲染的四旋翼，按 PX4 遥测实时摆姿态；俯视飞行地图（航迹/当前/目标）；HUD；**飞行控制**（解锁/起飞/降落/上锁/切模式、点击地图飞往某点）。
- **基准数据**：读取 `benchmarks/criterion-summary.csv`（真实、非手填），画 SM4/SM3 吞吐对比与加速比。

## 三种运行方式（对照）

| 方式 | 命令 | 数据源 | 用途 |
|---|---|---|---|
| **基站值守（正式）** | `python webviz/station_demo.py` | 队友树莓派 [private-ip] 上的 terminal + 模拟飞控 | 真实联调/演示：本机只做基站，全部数据来自飞行器 |
| **本机自环联调** | `python webviz/live_demo.py` | vfc 虚拟飞控 + terminal + gcs 全在本机 | 无飞行器时验证加密闭环与看板交互 |
| **日志回放** | `python webviz/server.py --port 8898 --index gcs.html --log webviz/demo.log` | 静态 demo.log | 无链路时看页面布局与历史演示数据 |

页面顶部胶囊区分状态：**● 实时链路**（飞行器在线）/ **● 基站待命**（基站值守、等待接入）/ **● 日志回放**。

### 基站值守（station_demo.py）

本机只启动 gcs + 看板：

```bash
python webviz/station_demo.py                     # 飞行器默认 [private-ip]
python webviz/station_demo.py --drone uav-terminal.local   # mDNS 主机名也可
```

- gcs 绑定 `0.0.0.0:9600`（遥测）、`0.0.0.0:9601`（SM2 双向认证 TCP）、`0.0.0.0:14550`（看板 C2 命令入口），C2 命令加密直发 `--drone:9602`。
- 启动横幅会打印本机局域网 IP（队友端 `--to/--auth` 填它）。Windows 首次运行允许防火墙提示。
- 飞行器接入后自动完成 SM2 双向认证并开始解密；未接入时看板显示 ● 基站待命，面板为 —。

### 无人机端（队友树莓派 [private-ip]）

树莓派上（aarch64 已构建 `terminal`），模拟飞控为 PX4 SITL 时：

```bash
./terminal --sk device_sk.hex --peer-pk gcs_pk.hex \
  --sitl udpin:127.0.0.1:14550 \          # SITL 在本机的 MAVLink 遥测口
  --to <基站IP>:9600 --auth <基站IP>:9601 \
  --cmd 0.0.0.0:9602                       # 收基站 C2 加密命令，解密注入飞控
```

若用 `vfc.py` 充当模拟飞控（树莓派同为 Python3 标准库）：

```bash
python3 webviz/vfc.py --to 127.0.0.1:14560 &          # 模拟飞控发往 terminal
./terminal --sk device_sk.hex --peer-pk gcs_pk.hex \
  --sitl udpin:127.0.0.1:14560 \
  --to <基站IP>:9600 --auth <基站IP>:9601 --cmd 0.0.0.0:9602
```

密钥文件约定：基站用 `gcs_sk.hex`/`device_pk.hex`；飞行器用 `device_sk.hex`/`gcs_pk.hex`。

## 一键活演示（本机完整加密闭环，无需 SITL/树莓派/WSL）

```bash
python webviz/live_demo.py            # 自动拉起 vfc + terminal + gcs + 看板（8898）
```

- 组件：**vfc**（`vfc.py` 虚拟四旋翼，替代 PX4 SITL）→ terminal → gcs → 看板，四进程全部走
  真实 link1 加密链路（SM2 双向认证 + SM4-GCM），看板 C2 按钮真实控制飞行。
- 控制：**起飞/降落/上锁/POSCTL/ALTCTL/悬停/返航/急停**按钮 + **点击轨迹图定点飞行**
  （DO_REPOSITION，到达精度 <1 m）；COMMAND_ACK 经加密遥测回传，"飞控回执"行实时显示。
- 端口表（回环）：9600 gcs 遥测 / 9601 gcs 认证 / 9602 terminal 命令 / 14550 gcs QGC 入 /
  14560 terminal SITL 入 / 14570 vfc。被残留进程占用时 `--reclaim` 自动回收。
- 日志在 `webviz/logs/live-*.log`；Ctrl+C 结束全部。

## 设计约束

- **不修改任何 Rust 代码，不改动密码协议**。看板对项目的密码链路（terminal↔gcs）是纯被动观察（tail 日志）；`飞行视图` 另开一条**看板直连 PX4 SITL 的 MAVLink 通道**（仅用于显示飞行状态与发送飞行指令），与密码链路并列、互不影响。
- **离线、零第三方运行时依赖**：Python 3 标准库 + 原生 Canvas + 本地内置的 `three.min.js`（MIT，r160.1，版权头原样保留）。无 CDN、无需 `pip install`（3D/遥测桥需要 WSL 侧已装的 `pymavlink`，仅 `--mavlink` 模式用到）。
- **看板跑在有浏览器的一侧**：要用**真实 SITL 遥测/控制**时，看板需与 SITL 同处 WSL（见下）；纯密码演示（六幕/基准）可在任意主机跑。

## 运行

```bash
# 纯日志模式（六幕 + 基准，不需要 SITL）
python webviz/server.py --port 8899

# 带飞行遥测/控制（需在 WSL 内，且 SITL 正在运行）
python webviz/server.py --port 8899 --mavlink "udpin:0.0.0.0:14550"
```

浏览器打开 `http://127.0.0.1:8899`（端口可自定；注意 8787 可能被其它程序占用）。

一键起 SITL + 看板：`bash tools/sitl_dashboard.sh`（WSL 内）。

### 让「实时监控」动起来
把三端输出重定向到看板 tail 的日志文件即可：

```bash
cargo run -p gcs -- listen --sk gcs_sk.hex --peer-pk device_pk.hex --selftest-attacks --count 0 >> webviz/demo.log 2>&1 &
cargo run -p terminal -- --sk device_sk.hex --peer-pk gcs_pk.hex --to 127.0.0.1:9600 --auth 127.0.0.1:9601 >> webviz/demo.log 2>&1 &
```

## 数据来源

| 面板 | 来源 |
|---|---|
| 基准图表 / `/api/bench` | `benchmarks/criterion-summary.csv` |
| 实时六幕 / `/events` | tail 日志文件，按 `crates/*/src/main.rs` 的 `println!` 格式解析 |
| 飞行视图 / `/events`(telem) + `/api/drone` | `--mavlink` 时由 `drone_bridge.py` 直连 SITL 解析 MAVLink |
| 飞行控制 / `/api/control` | POST 转发为 MAVLink 指令（`--mavlink` 时可用） |

`webviz/demo.log` 是 `make_demo_log.py` 从 `demo-run/*.log` 汇总的**真实运行日志**样例。

## API

- `GET /api/bench` → `{rows, host, count}`
- `GET /api/drone` → `{enabled, state, last_ack}`（未开 `--mavlink` 时 `enabled:false`）
- `POST /api/control` → `{action, params}`；action ∈ `arm|disarm|takeoff|land|mode|goto`；返回 `{ok, sent, ...}`
- `POST /api/c2` → `{action, params:{alt,lat,lon}}`；action ∈ `arm|disarm|takeoff|land|loiter|rtl|posctl|altctl|kill|goto`（除 goto 外造 `COMMAND_LONG`，goto 造标准 33 字节载荷的 `COMMAND_INT`；坐标为度×1e7，帧为 `MAV_FRAME_GLOBAL_INT`，相对高度先加新鲜遥测算出的 Home 海拔得到 AMSL。帧发往 `--c2` 指定的 gcs `--qgc-in` 端口，再经加密下发、终端注入；`COMMAND_ACK` 经解密遥测回传，看板显示在「飞控回执」行）
- `GET /api/mode` → `{live, logs, bridge}`：live=true 表示 tail 日志 6 秒内有更新（活链路）
- `GET /events` → SSE；密码链路事件 + `{kind:"telem", fields:{...}}` 遥测 + `statustext` + `[vfc]` 飞控日志
- `GET /three.min.js` → 本地 three.js
- `GET /api/health` → `{"ok":true}`

## 坐标约定与实现说明

- 3D 地面以起飞点为高度基准，模型使用 `rel_alt`（显示时最低为地面），不把估计器原点不同的 NED z 当成离地高度；HUD 保留真实高度读数。
- 起飞及地图导航的输入是相对起飞点高度，桥转换为海拔高度再发送；地图导航使用 `COMMAND_INT` 保留经纬度精度，并设置 DO_REPOSITION 的切换模式标志。
- 控制 API 等待最多 4 秒的 `COMMAND_ACK`，`ok:true` 表示飞控接受指令，最终运动结果仍看遥测。地图导航要求已解锁且相对高度至少 0.5 米。
- 回归检查：`python -m unittest discover -s webviz -p test_drone_bridge.py`，使用模拟 MAVLink 传输，不发送飞行指令。

### 校园场景与手柄

`hust-data.js` 是华中科技大学珞喻路主校区的离线 OpenStreetMap 数据，包含 584 个建筑轮廓、733 段道路/路径和 180 个绿地、水面、运动场等面状要素。`campus.js` 根据真实轮廓生成建筑、道路和绿地。默认校园全景，可切换无人机跟随、俯视，以及图书馆、青年园、喻家山等地标视角；二维地图可切换飞行区域和主校区全图。

仿真 NED 原点显示在西操场足球场中心（WGS84 30.514938275, 114.40096075）。这只是场景坐标对齐，不改变 PX4 的 GPS 配置。布局按米绘制；已标注的楼高或层数来自 OSM，其余楼高估算，树木分布为示意，地形采用平面；不包含建筑碰撞或航拍实景纹理。

地图数据归 OpenStreetMap contributors，按 [ODbL-1.0](https://opendatacommons.org/licenses/odbl/1-0/) 提供。来源查询、源文件 SHA-256、导出时间、校园边界 relation 及各要素 OSM ID 保存在数据 `meta` 和条目中。直接下载 OSM XML 后可通过 `python tools/export_hust_map.py <input.osm> webviz/hust-data.js` 重建。校园官方参考：[华科大校园地图](https://map.hust.edu.cn/OneMapMobile/Home/OneMap)。

先解锁、起飞，然后按住手柄方向键操作；松开后发送当前位置悬停指令，飞控按加速度和 jerk 限制刹车。W/S 前后、A/D 左右转向、Q/E 横移、R/F 升降、空格悬停。水平速度滑块从 0.5 m/s 到飞控实时读取的 `MPC_XY_VEL_MAX`；Shift 或“最大速度”按钮选择该上限，地图导航也使用所选速度。界面分别显示目标与实测地速；升降独立受飞控自动升降速度限制。切换标签、窗口失焦和触摸取消会结束操作；服务器连续 1.2 秒未收到手柄刷新也会发悬停指令。输入框聚焦时不响应飞行快捷键。

`POST /api/control` 的 `action:"pilot"` 参数 `direction` 为 `forward|backward|strafe_left|strafe_right|turn_left|turn_right|up|down|hold`，`speed` 是目标水平速度，服务器按实时飞控上限截断。桥按当前机头方向发送滚动 DO_REPOSITION 目标，前视距离根据目标速度、加速度、jerk 和导航接受半径计算，使目标点远于减速区；属于辅助位置控制，并非裸电机或姿态摇杆。上升/下降目标限制在 0.6–30 米；需要触地时使用自动降落按钮。参数过期时拒绝新的移动，但悬停与降落仍可执行。

当前 SIH quadx 仿真的飞控水平上限是 12 m/s；实际受保高推力、阻力和倾角限制。该模型使用线性阻力 `F_drag = SIH_KDV * v`，由质量 1 kg、阻力系数 1 和最大倾角 45° 得到保高极速约 9.8 m/s（`m*g*tan(tilt)/KDV`）。这个估算仅在确认 SIH quadx 参数后显示，不用于推断真实无人机性能。最近一次实测低档 1.5 m/s 的稳定均值 1.37 m/s；最大档稳定均值 9.68 m/s、峰值 9.73 m/s，停止刷新后成功减速悬停。原始记录在 `speed-verification.json`；WSL 内可用 `python3 tools/verify_sitl_speed.py --run-sitl-test` 重跑（会操纵本机 SITL 并在结束后降落）。速度参数语义见 [MAVLink DO_REPOSITION](https://mavlink.io/en/messages/common.html#MAV_CMD_DO_REPOSITION)，轨迹限制见 [PX4 参数说明](https://docs.px4.io/v1.15/en/advanced_config/parameter_reference.html)。

- MAVLink `ATTITUDE` 的 roll/pitch/yaw 单位是**弧度**；`LOCAL_POSITION_NED` 是 **NED（米，z 向下）**；`GLOBAL_POSITION_INT` 的 lat/lon 是 **1e7**、高度 **mm**。
- 服务端或前端把 NED 转成 three.js 的 Y-up 世界（East→X、Up→Y、North→Z 取反）。
- 前端只在 SSE 回调里更新 `FL.target`，由单个 `requestAnimationFrame` 循环做插值后渲染，把网络速率（~50Hz）与帧率解耦。
- 模式名按 PX4 位域解码（main=bit16-23, sub=bit24-31），非简单整数枚举。

## 校园视觉与稳定性

飞行页采用“喻园 · 林间航线”的森林绿、石色和暖金配色，可切换“林间 · 晨光”和“喻园 · 暖阳”。教学楼、宿舍和研究/图书馆建筑使用不同的示意材质；近景有屋顶收边、设备、球场标线和多层树冠。材质与装饰并非实测建筑立面。

地面、绿地、道路和球场使用独立高度与深度偏移；渲染器采用对数深度并随观察距离调整近裁面。窗格纹理使用 mipmap、各向异性过滤和距离淡出，避免远景摩尔纹。植被位置固定，可重复生成；近处显示多层树冠，远处切换简化模型，以控制绘制开销。遥测插值按经过时间计算，避免刷新率差异改变动画速度。

离线验证：`node webviz/check_campus.cjs` 检查几何、实例矩阵、装饰可重复性、地面深度保护与植被三角形预算。飞控回归：`python -m unittest discover -s webviz -p test_drone_bridge.py`。

## 已知边界

- **飞行控制依赖 SITL 能通过预检**。`PX4_SITL none` 机型缺少加速度计/气压计/罗盘，arm 会被拒（`COMMAND_ACK result=1`）。带传感器的机型（如 SIH `AIRFRAME=10040`）在 **EKF 收敛后**（约 60–90 秒）可以成功解锁；但 SIH 估计器偶尔报 `horizontal velocity unstable / Yaw estimate error` 并触发自动上锁，持续稳定飞行需要调好的机型（如已构建的 Gazebo x500）。遥测、模式切换、地图、3D 不受影响。
- 浏览器会告诉你桥是否启用：控制按钮点击后若提示 `drone bridge disabled (start with --mavlink)`，说明当前看板没有以 `--mavlink` 启动（例如它是 Windows 侧那个纯日志实例）——请改用 WSL 内带 `--mavlink` 的实例（默认 8899）。
- WebGL 不可用时，3D 视图会给出提示（不崩溃）。

## 持久化运行（WSL，systemd）

看板需要与 SITL 同在 WSL 且常驻。仓库带一个 systemd 单元：

```bash
# 在 WSL 内（需 sudo）
sudo cp tools/a136-dashboard.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now a136-dashboard
# 打开 http://127.0.0.1:8899 ；停止：sudo systemctl stop a136-dashboard
```

## 页面（四页拆分）
- 门户 http://127.0.0.1:8899/ ：拓扑总览 + 飞行视图
- 地面基站 http://127.0.0.1:8898/ （server --index gcs.html）：认证/解密/拦截/上云/回放。布局 = 左列「链路全景拓扑 + 事件流」、右列状态面板（认证/遥测/攻击/C2 跨两行）、底部全宽「云端·解封回放」（含混合加密三件套卡片）。C2 面板含**解密遥测 HUD**（高度/地速/航向/姿态/电量，取自链路①解密流）与**飞控回执**（COMMAND_ACK 经解密遥测回传），动作按钮（解锁/起飞/降落/上锁）+ 模式按钮（POSCTL/ALTCTL/悬停/RTL）+ 急停
- 实时监控 /monitor.html：遥测计数 + 事件流
- 基准数据 /bench.html：吞吐图表
- 共享：style.css / app.js（SSE）/ bench.js / flight.js

## 可执行控制的虚拟飞控（VFC）

`vfc.py` 是简化的演示飞行模型，适用于本机控制与 Pi 密码链路联调。
它实际执行起飞、定点移动、悬停、返航、降落；不是 PX4 的真实飞行动力学。
本机看板和基站可以控制同一个模型：本机经独立 localhost MAVLink 通道，
基站经自身 GCS 加密命令 → Pi terminal 解密 → 模拟器源端口。

```powershell
python webviz/vfc.py --to 127.0.0.1:14550 --to [private-ip]:14550 --bind 0.0.0.0:14570 --origin-lat 45.467115 --origin-lon -73.757831 --origin-alt 30
```

保持一个遥测源，替换旧模拟器后再启动；Pi terminal 仍向 `[private-ip]:9600` 发送密文。
运行中的本机看板入口 `http://127.0.0.1:8899/`。

- `DO_REPOSITION` 是命令 **192**；179 是 `DO_SET_HOME`，二者不混用。
- `COMMAND_INT` 经纬度按度×1e7编码；`COMMAND_LONG` 经纬度字段使用度。
- 手柄内部朝向/ATTITUDE 使用弧度；`DO_REPOSITION` 的 yaw（param4）线上使用度。
- `NAV_TAKEOFF` 高度按海拔解释；`COMMAND_INT` 的定点高度遵循 GLOBAL/RELATIVE frame。
- AUTO.RTL/AUTO.LAND 模式会进入实际返航/降落相位，不仅更改模式名称。
- 已达到目标高度时，重复起飞指令不会取消正在执行的定点或返航任务。
- 命令日志包含来源地址和执行相位；同时操作时后到的有效命令可以覆盖之前的任务。
- `--initial-state <JSON>` 可恢复看板位置/高度快照，以便更新模型时保持悬停状态。

验证：`python -m unittest discover -s webviz -p "test_*.py"`，包含 UDP 回执、
起飞/降落、标准帧坐标与 CRC、模式返航/降落和重复起飞行为。
