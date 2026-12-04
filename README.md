# ZTE ONT Toolbox

在 macOS 上原生运行的中兴光猫工具，提供本机 Web 界面和命令行入口。通过 HTTP FactoryMode 接口获取临时 Telnet 凭据，再读取设备信息与备份配置，无需 Windows、EXE 或 Wine。

## 功能

- 检测 HTTP 80/8080 与 Telnet 23 的连通性。
- FactoryMode 握手、Telnet 开启与临时凭据获取。
- 读取 SN/MAC、PON 配置、内核、运行时间、启动参数、Flash 分区、挂载和串口状态。
- 查看用户配置目录和 Telnet 配置，导出 JSON 诊断报告。
- 原样备份 `/userconfig/cfg/` 下不超过 4 MiB 的配置文件，校验字节数并计算 SHA-256。
- 支持没有 `base64` 的固件，自动回退到 `hexdump` / `od`。
- 通过厂商串口接口启用 TTL 交互。

配置查询与备份不修改设备。服务控制页的按钮会改变 Telnet 或串口状态；持续时间、凭据有效期及是否跨重启保留由固件决定。本项目不实现刷机、SN/MAC 修改、配置恢复或任意 shell 命令入口。

## 安装与启动

需要 Python 3.10 或更新版本。macOS Apple Silicon 已实测；其他平台尚未完整验证。

```sh
git clone https://github.com/luufox/zte-ont-toolbox.git
cd zte-ont-toolbox
./setup.command
./"Open ONT Tool.command"
```

也可以在 Finder 中双击 `setup.command`，安装后双击 `Open ONT Tool.command`。

界面地址为 [http://127.0.0.1:8765](http://127.0.0.1:8765)，只监听本机。填写自己光猫的管理 IP 和 Web 端口，点击“测试连接”。已有 Telnet 账号时直接填写；需要临时凭据时在“服务控制”中开启 Telnet，成功后自动用于后续读取。

```sh
# 不打开浏览器，只启动服务
.venv/bin/python ui_server.py --no-browser

# 指定本机监听端口
.venv/bin/python ui_server.py --port 8766
```

关闭启动终端或按 Ctrl+C 停止服务。同一端口已有本工具运行时，启动器会复用它。

## 命令行

```sh
./factorymode --help
./factorymode open -i 192.168.1.1 -p 80
./factorymode open -i 192.168.1.1 -p 80 -u factorymode --ask-password
./factorymode open -i 192.168.1.1 -p 80 -serial
```

兼容旧 EXE 的 `-l xxx` 参数写法，但 Python 实现不需要 license 文件。这里 **`-p` 表示 HTTP 端口**；与直接运行上游脚本的 `-p` 密码参数不同。

每次只使用一组工厂认证凭据，不循环枚举账号密码。默认凭据来自上游公开实现及原 EXE；不同固件可能不接受。可用 `--ask-password` 或环境变量 `ZTE_FACTORY_PASSWORD` 指定密码，避免密码写入 shell 历史。

`--profile upstream` 使用 `version50` 认证格式；`--profile exe` 使用已捕获的旧 EXE `time…` 请求格式。

## 数据与凭据

- 账号密码保留在当前界面进程内，不写入浏览器存储，不随目标 IP 变化而自动转用于另一台设备。
- CLI 使用 `-o result.json` 时会显式保存返回凭据，文件权限为 `0600`。
- macOS 备份默认保存到 `~/Library/Application Support/ZTE ONT Toolbox/backups/`。
- 可通过环境变量 `ZTE_TOOL_DATA_DIR` 改变本机数据目录。
- 信息视图默认隐藏常见密码字段；选择“显示敏感字段”后需重新读取。
- 加密或二进制配置按原样保存，本工具不声称已解密。
- 仓库不含真实设备配置、登录凭据、设备标识、串口录像或固件备份。

## 协议与兼容修复

工具不是向设备发送一条 `telnetd` 命令，而是调用厂商 HTTP 接口：

1. `/webFac`：`RequestFactoryMode.gch`。
2. `/webFac`：`SendSq.gch?rand=N`，协商 AES 密钥。
3. `/webFacEntry`：加密认证请求。
4. `/webFacEntry`：加密 Telnet/串口控制请求。

Telnet 凭据由设备返回，工具解密读取。部分 F657GV9 固件会在完整 AES 数据后附加多余字节：适配层仅解密完整块，并要求完整的 NUL 终止字符串，避免把缺失密文补零后误判结果。

请求有超时限制，不使用环境代理，不跟随重定向。界面 API 校验本机 Host、请求来源和每次启动生成的令牌；同一时刻只执行一项设备操作。

## 验证范围

F657GV9 上已实测原生 Telnet 开启、登录、常用信息读取、配置备份和报告导出。串口开启接口已返回成功，并恢复 Navop 的日志和 `Login:` 提示；串口登录及交互命令验证尚未完成。不同型号和固件的接口、字段及持久化行为可能不同。

```sh
.venv/bin/python test_protocol.py
.venv/bin/python test_ui.py
```

测试仅连接本机模拟服务，不访问真实光猫。覆盖旧/新协议、EXE 请求格式、异常 AES 尾字节、认证失败停止、API 来源限制、凭据隔离、脱敏和备份传输校验。

## 来源与许可

基于 [douniwan5788/zte_modem_tools](https://github.com/douniwan5788/zte_modem_tools)，保留所需原始源码与许可于 `upstream/`。

- 上游固定提交：`50788af6b0c11690fc2c8fe8f006a34b7c3cd74e`
- 适配内容：Mac 本机界面、单账号 CLI、HTTP 响应修复、Telnet 只读诊断、原样配置备份及测试。
- 许可：AGPL-3.0，见 [LICENSE](LICENSE) 与 [上游说明](upstream/NOTICE.md)。

仅用于你拥有或获授权管理的设备。项目不与设备厂商或运营商关联。
