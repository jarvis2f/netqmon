# NetQMon 本地运行配置说明

本目录包含适用于 IntelliJ IDEA / RustRover 的本地运行与调试配置。

## 运行配置概览

### 1. 标准开发模式 (Local)

| 运行配置名称 | 类型 | 作用说明 | 默认参数与环境变量 |
| :--- | :--- | :--- | :--- |
| **`Controller Backend (Local)`** | Cargo Command | 启动开源 Collector 后端服务（默认使用 journal + Parquet 存储引擎，数据目录独立于 SQLite 控制面） | `run --package netqmon-collector`<br>• `NETQMON_CLASSIFIER_SOCKET=/tmp/netqmon/classifierd.sock`<br>• `NETQMON_DPI_ENABLED=true`<br>• `NETQMON_COLLECTOR_DATABASE_PATH=$PROJECT_DIR$/target/netqmon-local.db`<br>• `NETQMON_COLLECTOR_POLICY_DB_PATH=$PROJECT_DIR$/target/netqmon-policies-local.db`<br>• 内部 API 绑定 `127.0.0.1:8091` |
| **`Controller UI (Local)`** | npm / pnpm | 启动开源前端 Next.js 控制台开发服务 | `apps/controller-ui`（默认端口 `3000`）<br>• `NETQMON_COLLECTOR_INTERNAL_URL=http://127.0.0.1:8091` |
| **`Controller (Local)`** | Compound | **复合启动项**：一键并行启动 `Controller Backend (Local)` 与 `Controller UI (Local)` | 推荐日常完整开发调试使用 |

### 2. 演示站模式 (Demo)

| 运行配置名称 | 类型 | 作用说明 | 默认参数与环境变量 |
| :--- | :--- | :--- | :--- |
| **`Controller Backend (Demo)`** | Cargo Command | 启动只读离线 Demo Collector（内置 7 天合成数据引擎 + `TrafficEngine` + 离线 GeoIP + 实时流量模拟） | `run --package netqmon-collector`<br>• `NETQMON_DEMO_MODE=true`<br>• `NETQMON_UI_ADDR=127.0.0.1:3001`<br>• `NETQMON_COLLECTOR_DATABASE_PATH=$PROJECT_DIR$/target/netqmon-demo.db`<br>• `NETQMON_TRAFFIC_DATA_DIR=$PROJECT_DIR$/target/netqmon-demo-traffic`<br>• 免除 classifierd、libndpi、License 与外网依赖 |
| **`Controller UI (Demo)`** | npm / pnpm | 启动 Vite 开发服务器，代理 `/api` 到 Demo Backend（运行时从 `/api/auth/me` 自动识别 Demo 模式） | `apps/controller-ui`（默认 Vite 端口 `5173`）<br>• `NETQMON_UI_PROXY_TARGET=http://127.0.0.1:3001` |
| **`Controller (Demo)`** | Compound | **一键 Demo 启动项**：并行启动 `Controller Backend (Demo)` 与 `Controller UI (Demo)` | 推荐本地一键预览和调试公开 Demo 站效果 |

## 本地启动与调试步骤

### 启动普通开发环境：
1. **启动开源系统**：
   - 选择运行 **`Controller (Local)`**（复合项），将同时启动后端 Collector 与前端 Controller UI。
   - 打开浏览器访问对应本地地址即可体验 NetQMon 控制台。

### 启动 Demo 演示环境：
1. **一键启动 Demo 模式**：
   - 选择运行 **`Controller (Demo)`**（复合项），后端会在每次启动时自动重置并在 `target/netqmon-demo*` 中生成对齐当前时间的 7 天合成流量数据。
   - 访问 Vite 开发地址或直接访问 `http://127.0.0.1:3001`（若已执行前端构建）即可体验只读免登录的公开演示站。
