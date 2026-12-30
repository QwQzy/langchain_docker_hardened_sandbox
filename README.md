# langchain_docker_hardened_sandbox

> **非官方项目声明 / Unofficial Project Notice**
>
> 本项目为个人独立开发与维护的**第三方非官方开源项目**，与 **LangChain, Inc.**、**LangChain**、**LangSmith**、**DeepAgents** 以及 **Docker, Inc.** 均**无任何官方隶属、授权、背书或合作关系**。文中及代码中提及的相关名称仅用于说明接口兼容性与适配目标。

默认收紧的 Docker 加固沙箱后端，实现了 LangChain DeepAgents 的 `SandboxBackendProtocol`（继承自 `BaseSandbox`），并提供对应 LangChain `ShellToolMiddleware` 的默认安全 `HardenedDockerExecutionPolicy`。

- 仓库地址：`https://github.com/QwQzy/langchain_docker_hardened_sandbox`

## 设计原则

- **默认收紧，显式放行**：默认启用 `--network=none`、`--read-only`、`--tmpfs`、`--cap-drop=ALL`、`--user=1000:1000`、`--security-opt=no-new-privileges:true`、`--memory` 与 `--memory-swap` 同值禁用 swap、`--cpus`、`--pids-limit`。任何放宽（出口代理、宿主机 bind mount、敏感环境变量、assistant-scoped 生命周期等）必须显式传参。
- **容器规格不可变**：通过冻结的 `HardenedContainerSpec` 统一校验并生成 `docker run` 参数，避免运行期漂移或漏设关键参数（例如漏设 `--memory-swap`、放行 uid 0 或 `--network=host`）。
- **不依赖镜像 Dockerfile 配置**：所有加固参数由 backend 在启动容器时强制注入，不假设镜像内已配置 `USER` 或裁剪能力。
- **无 `docker cp` / 无默认 `-v` 挂载**：`upload_files()` / `download_files()` 通过 POSIX `/bin/sh` + `docker exec` stdio 流传输文件（不依赖镜像内安装 `python3`），`execute_script_stdin()` 支持不落盘直接通过 stdin 执行脚本；需注意 `BaseSandbox` 自带的 `ls`/`read`/`glob`/`edit` 辅助命令本身仍依赖镜像内具备 `python3`。
- **超时与 TTL 自动回收重建**：命令超时后立即 `docker rm -f` 销毁容器以终止残留失控进程，下次调用自动重建干净容器；配置 `idle_ttl_seconds` 后空闲过期同样自动销毁并重建，而不会让 backend 实例永久失效。
- **seccomp 版本化与 fallback**：通过 `SeccompProfileRef` + `SeccompProfileRegistry` 管理带版本号、镜像族匹配和可选 SHA-256 校验的 seccomp 白名单，并支持 `STRICT`、`FALLBACK_DOCKER_DEFAULT`、`AUDIT_LOG` 三种漂移处理策略。
- **适配只读根文件系统**：`HardenedDockerSandbox.enable_capture_offload = False`，避免 `FilesystemMiddleware` 默认往只读根目录 `/large_tool_results` 写入 offload 文件。

## 目录结构

```text
.
├── README.md
├── LICENSE
├── .gitignore
├── .editorconfig
├── __init__.py          # 公开 API 导出
├── spec.py              # 不可变 HardenedContainerSpec、网络/tmpfs/volume 配置与预设
├── seccomp.py           # seccomp 白名单版本管理、校验与 fallback
├── backend.py           # HardenedDockerSandbox（SandboxBackendProtocol 实现）
├── policy.py            # HardenedDockerExecutionPolicy（DockerExecutionPolicy 子类）
└── profiles/
    ├── python-code-exec.v1.json   # 计算型 Python 刷题场景白名单模板
    └── audit-log.v1.json          # SCMP_ACT_LOG 审计采集配置
```

## 环境要求

- Python >= 3.11
- 已安装 `deepagents`、`langchain`
- 运行真实容器时需要宿主机安装并启动 Docker CLI / Daemon

## 获取与引入

克隆到名为 `hardened_docker_sandbox` 的包目录下，并将父目录加入 `PYTHONPATH`：

```bash
git clone https://github.com/QwQzy/langchain_docker_hardened_sandbox.git
export PYTHONPATH="$(pwd):$PYTHONPATH"
```

## 快速开始

### 1. 接入 DeepAgents（`create_deep_agent` / `FilesystemMiddleware`）

`HardenedDockerSandbox` 启动一次后台常驻容器（`docker run -d ... sleep infinity`），后续每次 `execute` / `ls` / `read_file` / `write_file` / `edit_file` / `grep` / `glob` 通过 `docker exec` 复用同一容器，退出上下文时自动 `docker rm -f` 清理。

```python
from deepagents import create_deep_agent
from langchain_docker_hardened_sandbox import HardenedContainerSpec, HardenedDockerSandbox

spec = HardenedContainerSpec.for_coding_agent(
    image="python:3.12-slim",
    workspace_size="200m",
    memory="512m",
    cpus="1.0",
    pids_limit=128,
)

with HardenedDockerSandbox(spec=spec) as backend:
    agent = create_deep_agent(model="openai:gpt-4.1", backend=backend)
    # 也可直接传给 FilesystemMiddleware(backend=backend)
```

### 2. 受控出网：internal 网络 + 出口代理（凭据外置）

```python
from langchain_docker_hardened_sandbox import (
    HardenedContainerSpec,
    HardenedDockerSandbox,
    NetworkConfig,
)

spec = HardenedContainerSpec.for_coding_agent(
    network=NetworkConfig.via_egress_proxy(
        internal_network="internal-net",
        proxy_url="http://egress-proxy:3128",
    ),
    # 沙箱内仅传占位符（surrogate），真实密钥由出口代理在边界外注入
    env={"OPENAI_API_KEY": "surrogate-dummy-token"},
    allow_sensitive_env=True,
)

with HardenedDockerSandbox(spec=spec) as backend:
    res = backend.execute("python3 -c 'print(1 + 1)'")
    print(res.output, res.exit_code)
```

### 3. 刷题 / 计算型代码执行预设（stdin 注入，不落盘）

```python
from langchain_docker_hardened_sandbox import HardenedContainerSpec, HardenedDockerSandbox

spec = HardenedContainerSpec.for_code_judge(image="python:3.11-slim")

with HardenedDockerSandbox(spec=spec) as backend:
    res = backend.execute_script_stdin("print(sum(range(101)))", timeout=5)
    print(res.output)
```

### 4. seccomp 版本化与漂移 fallback

```python
from langchain_docker_hardened_sandbox import (
    HardenedContainerSpec,
    SeccompFallbackPolicy,
    SeccompProfileRef,
)

seccomp_ref = SeccompProfileRef.builtin(
    "python-code-exec",
    version="v1",
    image_family="python",
    fallback_policy=SeccompFallbackPolicy.FALLBACK_DOCKER_DEFAULT,
)

spec = HardenedContainerSpec.for_code_judge(seccomp=seccomp_ref)
```

### 5. 配合 LangChain `ShellToolMiddleware`

```python
from langchain.agents.middleware import ShellToolMiddleware
from langchain_docker_hardened_sandbox import (
    HardenedContainerSpec,
    HardenedDockerExecutionPolicy,
)

middleware = ShellToolMiddleware(
    execution_policy=HardenedDockerExecutionPolicy(
        spec=HardenedContainerSpec.for_coding_agent()
    )
)
```

## 安全边界与适用范围

加固 Docker 是一道有效的执行边界，适用于单租户、内部工具、代码来源半可信的场景，但**无法消除共享内核的底层结构性风险**（如内核零日漏洞、侧信道、`/proc` 信息暴露）。以下场景应将加固 Docker 退回为纵深防御中的一层，并引入 microVM（如 Firecracker）或 gVisor：

- 多租户共享同一宿主机；
- 执行完全不可信且有动机寻找内核逃逸路径的代码；
- 合规或客户合同明确要求硬件级虚拟化隔离。

## Disclaimer & License

- 本项目按“现状（AS IS）”提供，不附带任何明示或暗示的担保；使用前请结合自身威胁模型完成安全评估。
- 再次声明：本项目为个人开源项目，**并非 LangChain 官方维护或认可的组件**。
- 本项目采用 [MIT License](./LICENSE) 开源。