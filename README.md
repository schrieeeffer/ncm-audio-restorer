# NCM Audio Restorer

一个用于将网易云音乐 `.ncm` 文件解密还原为普通音频文件的轻量级 C++ 工具。

项目目前是单文件实现，不依赖第三方库，支持 Windows 下拖拽使用和命令行批量转换。程序会读取 `.ncm` 文件中的元数据并自动识别真实音频格式，常见输出包括 `.mp3`、`.flac`、`.ogg` 等。

## 功能特性

- 支持将 `.ncm` 文件还原为可直接播放的音频文件
- 支持一次处理多个文件
- 支持 Windows 下拖拽 `.ncm` 文件到可执行程序上转换
- 自动解析元数据中的音频格式并生成对应扩展名
- 内置 AES-128、Base64 和音频流解密逻辑，无需额外依赖
- 支持多种音频头探测，包括 `ID3`、MP3 frame、`fLaC`、`OggS`

## 支持系统

当前项目正式支持 Windows。

仓库中的 `ncm_decrypt.exe` 是 Windows 可执行文件，只能在 Windows 上直接运行。源码中虽然保留了非 Windows 平台的入口逻辑，但 Linux / macOS 尚未完整测试。

## 使用方式

### 拖拽转换

在 Windows 中，将一个或多个 `.ncm` 文件直接拖到 `ncm_decrypt.exe` 上即可开始转换。

转换完成后，输出文件会生成在原 `.ncm` 文件所在目录。例如：

```text
song.ncm
```

可能会输出为：

```text
song.mp3
```

如果源文件实际是无损音频，也可能输出为：

```text
song.flac
```

### PowerShell 命令行转换

如果 `ncm_decrypt.exe` 和 `.ncm` 文件都在当前目录：

```powershell
.\ncm_decrypt.exe "song.ncm"
```

转换其他目录中的文件：

```powershell
.\ncm_decrypt.exe "D:\Music\song.ncm"
```

一次转换多个文件：

```powershell
.\ncm_decrypt.exe "song1.ncm" "song2.ncm" "song3.ncm"
```

说明：在 PowerShell 中，运行当前目录下的 exe 需要加 `.\` 前缀。直接输入 `ncm_decrypt.exe` 可能会报错。

### CMD 命令行转换

如果你使用的是 Windows CMD，并且 exe 在当前目录，可以执行：

```cmd
ncm_decrypt.exe "song.ncm"
```

也可以写成：

```cmd
.\ncm_decrypt.exe "song.ncm"
```

## 从源码编译

请先安装支持 `g++` 的 C++ 编译环境，例如 MinGW-w64。

在项目目录中执行：

```bash
g++ ncm_decrypt.cpp -o ncm_decrypt.exe -lshell32
```

编译完成后会生成：

```text
ncm_decrypt.exe
```

## 项目结构

```text
.
├── ncm_decrypt.cpp   # 核心源码
├── ncm_decrypt.exe   # Windows 可执行文件
├── 使用说明.txt       # 离线使用说明
└── README.md         # 项目说明文档
```

## 实现概览

程序的主要处理流程如下：

1. 读取并校验 `.ncm` 文件头。
2. 解密 RC4 密钥数据。
3. 解析并解密音乐元数据，提取真实音频格式。
4. 跳过 CRC、Gap 和封面图片数据。
5. 自动探测音频流解密参数。
6. 解密音频数据并写入输出文件。

其中 AES-128 实现参考了 tiny-AES-c 的思路，代码内已包含完整实现，因此不需要 OpenSSL 等外部加密库。

## 注意事项

- 输出文件会生成在源 `.ncm` 文件同一目录下。
- 如果同名输出文件已经存在，程序会直接覆盖该文件。
- 程序依赖 `.ncm` 文件中的元数据判断输出格式；如果无法识别，默认使用 `.mp3`。
- 当前工具不会修改原始 `.ncm` 文件。
- 请确保路径中有写入权限，否则可能无法生成输出文件。

## 常见问题

### 为什么输出不是 mp3？

`.ncm` 只是加密容器，里面的真实音频格式可能是 MP3、FLAC、OGG 等。程序会尽量读取元数据中的 `format` 字段，并使用真实格式作为输出扩展名。

### 可以批量转换吗？

可以。你可以在命令行中一次传入多个 `.ncm` 文件，也可以在 Windows 中同时选中多个 `.ncm` 文件后拖到 `ncm_decrypt.exe` 上。

### 为什么 PowerShell 里输入 ncm_decrypt.exe 会报错？

PowerShell 默认不会直接从当前目录查找命令。请改用：

```powershell
.\ncm_decrypt.exe "song.ncm"
```

### 需要安装其他依赖吗？

运行已编译的 `ncm_decrypt.exe` 不需要额外依赖。  
如果要从源码编译，需要安装 C++ 编译器，例如 MinGW-w64。

## 免责声明

本项目仅用于学习、研究和个人合法使用。请勿将本工具用于侵犯版权、绕过平台规则或任何违反当地法律法规的用途。使用者应自行确保拥有相关音频文件的合法使用权。
