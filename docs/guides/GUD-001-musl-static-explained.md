# 为什么之前的静态版本会崩？——写给不熟悉 C / OpenSSL 的同事

> 结论先放这里：**不是 musl 坏了，也不是 Go 的错，而是 OpenSSL 在“配置阶段”看到
> `-static` 就自动关掉了线程支持，导致静态库里的锁全是空壳。多个线程同时改同一张
> 全局表，把堆写坏了，最后在 `free()` 时被发现并崩溃。**

---

## 1. 先认识几个名词

| 名词 | 一句话解释 | 类比 |
|---|---|---|
| **OpenSSL / Tongsuo** | 提供 TLS/SSL 加密通信的 C 库；Tongsuo 是国密增强版 | 一套“加密工具箱” |
| **C 库（libc）** | 提供 `malloc`、`free`、线程、文件等基础函数 | 城市的水电煤 |
| **glibc** | Linux 上最常见的 C 库（Ubuntu/Debian 默认） | 自来水公司 A |
| **musl** | 更小、更干净的 C 库，常用于 Alpine / 静态发布 | 自来水公司 B |
| **静态链接** | 把库代码直接复制进可执行文件，运行时不需要 `.so` | 把工具箱焊死在车上 |
| **动态链接** | 运行时再去加载 `.so` | 到地方再租工具 |
| **线程** | 同一个进程里并行干活的“工人” | 多个收银员 |
| **锁（mutex/rwlock）** | 同一时刻只允许一个工人改共享数据的机制 | 收银台的排队栏杆 |
| **竞态（race）** | 没锁好，两个工人同时改同一份数据 | 两个人同时改同一本账 |
| **LDFLAGS** | 链接阶段的参数（告诉链接器去哪找库、怎么链） | 装车时的固定方式 |
| **CFLAGS** | 编译阶段的参数（优化、宏、头文件路径） | 零件的加工方式 |
| **Configure** | OpenSSL 自带的构建配置脚本，生成 Makefile | 施工前的图纸确认 |
| **cgo** | Go 调用 C 代码的机制 | Go 和 C 之间的翻译 |
| **segfault（SIGSEGV）** | 进程访问了不该访问的内存，被系统杀掉 | 闯红灯被拦下 |

### 关键区别：`static` 有三种含义，很容易混

1. **库是静态的**：`libssl.a`，链接时复制进程序；
2. **可执行文件是静态的**：运行时不依赖 `.so`（`-static`）；
3. **OpenSSL 的 Configure 眼里的 `-static`**：它认为“这大概是个全静态程序，
   可能跑在没线程的环境里”，于是**顺手把线程支持关了**。

第 3 条就是这次事故的根源。它写在 OpenSSL 源码里（`Configure` 第 1472 行）：

```perl
if (grep { /-static/ } @{$config{LDFLAGS}}) {
    disable('static', 'pic', 'threads');   # ← 连 threads 一起关
}
```

---

## 2. 当时的现象

跑 SDK 的并发测试（100 个连接同时握手）：

```
SIGSEGV: segmentation violation
PC=0x... addr=0x0
signal arrived during cgo execution
```

崩溃点看起来飘忽不定：

- 有时在 `SSL_read`
- 有时在 `SSL_write` → `ERR_clear_error`
- 纯 C 测试里在 `free` / `realloc` → musl 的 `get_meta`

新手最容易在这里迷路：**崩溃的位置不是出错的位置**。
就像水管破了，水最后从天花板滴下来——漏水点在墙里，不在天花板。

---

## 3. 排查过程（像侦探一样）

### 3.1 先怀疑 Go：错误处理

我们最初以为是 Go 的 cgo 跨线程读错误队列的问题，于是做了「错误在同一次 C 调用内捕获」
的改造。这个改造本身是对的（保留），但**没有解决崩溃**——

> 诊断原则：修完一个可疑点后问题还在，就说明它不是根因。

### 3.2 用纯 C 复现：排除 Go

写了一个**不含任何 Go 代码**的小程序：N 个 pthread，每个线程用 OpenSSL 建上下文、
做握手。结果：

```
C pthreads N=1  通过
C pthreads N=10 段错误
```

Go 被排除——**C 自己就会崩**。

### 3.3 检查锁：锁居然不锁

写程序用 OpenSSL 自己的锁 API 保护一个计数器，10 个线程各加 1 万次：

```
期望 counter = 100000
实际 counter =  82580     ← 丢了很多次
```

说明 `CRYPTO_THREAD_write_lock()` **根本没有互斥效果**。

### 3.4 看库里的真实实现

```bash
nm libcrypto.a | grep threads
# 发现链接的是 threads_none.o —— “无线程”版本
```

再反汇编：

```asm
CRYPTO_THREAD_write_lock:
    mov  (%rax), %eax
    cmp  $0x1, %eax     # 只读了个字段
    ...
    ret                 # 没有任何加锁指令
```

### 3.5 往上找：为什么编成了无线程版

查 OpenSSL 的 `Configure`，发现了第 1 节那条规则：
**LDFLAGS 里有 `-static` → `disable('threads')`。**

我们的静态构建恰好这么传的：

```bash
./config ... no-shared -static    # ← 就是这里
```

于是 `-static` 触发了“关线程”，静态库变成无锁版本；并发一上来就把堆写坏，
musl 的 `free` 检查到块头不对，主动执行 `hlt`（故意崩溃），表现为 SIGSEGV。

---

## 4. 根因图解

```
配置阶段
  ./config ... -static
        │
        ▼
  OpenSSL Configure: “全静态 → 大概单线程”
        │
        ▼
  disable('threads')  →  编译 threads_none.c
        │
        ▼
  库里没有真正的锁（lock 函数是空壳）

运行阶段（并发）
  线程 A ─┐
          ├─ 同时改同一张全局哈希表（OBJ 名称表 / provider 表）
  线程 B ─┘
        │
        ▼
  表结构被写坏 → 堆内存出现垃圾指针
        │
        ▼
  下一次 free()/realloc() 碰到垃圾 → 分配器检查失败
        │
        ▼
  musl 主动崩溃（hlt）→ SIGSEGV
```

为什么 glibc 不崩？两个原因叠加：

1. 我们的 **glibc 静态**分支没有给 Configure 传 `-static`，线程是开的；
2. glibc 的分配器对“已被写坏、但还没被用到”的内存更宽容，musl 更严格。
   严格不是坏事——它帮我们更早发现了问题。

---

## 5. 修复：把“配置”和“链接”分开

```bash
# 配置：不出现 -static，线程保持开启
./config ... no-shared threads

# 编库
make build_libs

# 链接程序时才加 -static
make build_programs LDFLAGS=-static
```

对应到本仓库的 `script/build.just`：

```bash
if [ "{{link}}" = static ]; then
    libflag=no-shared
    ldflag=""            # 关键：不再把 -static 交给 Configure
else
    libflag=""
    ldflag=""
    export LDFLAGS="-Wl,-rpath,$PREFIX/lib"
fi
if [ "{{link}}" != dynamic ]; then
    make -j"$(nproc)" build_libs
    make -j"$(nproc)" build_programs LDFLAGS="-static"
fi
```

**一句话记住**：`-static` 是“链接期”的事，不要让“配置期”看到它。

---

## 6. 修完怎么验证

```bash
# 1. 库里应该有 threads_pthread.o，而不是 threads_none.o
nm build/8-4-stable/tongsuo-amd64-musl/lib/libcrypto.a | grep threads_pthread

# 2. 纯 C 并发建上下文，10/50 线程都应通过
/tmp/ctx_mt 50

# 3. SDK 全套测试（musl 静态）
just test 8.4 musl static amd64

# 4. 五个方向互通
just examples-interop 8.4 musl static amd64
```

修复后的结果：

| 检查 | 修复前 | 修复后 |
|---|---|---|
| `libcrypto.a` 里的线程实现 | `threads_none.o` | `threads_pthread.o` |
| C 并发 `SSL_CTX_new` N=10 | 段错误 | 通过 |
| C pthread 并发握手 N=10 | 段错误 | 通过 |
| SDK musl 静态全套测试 | SIGSEGV | 8/8 包通过 |
| musl 静态互通 | 无 | 五方向通过 |

---

## 7. 经验教训

1. **“能编译”不等于“能跑”**：静态库编出来很容易，线程安全要靠配置。
2. **“musl 不行”是误判**：同样的库换 glibc 就好，说明问题在构建参数，不在 libc。
3. **“Go 的错”也是误判**：纯 C 复现是分水岭——它把 SDK、Go、cgo 全部排除。
4. **崩溃点 ≠ 出错点**：堆损坏的现场往往在 `free`，破口在更早的并发写。
5. **锁要验证，不要假设**：计数器丢更新是最直接的锁失效证据。
6. **看产物，不要猜**：`nm`/`objdump` 能看到“链接了哪个 .o、函数里有没有锁指令”。

---

## 8. 术语小抄（遇到再查）

- `libssl.a` / `libcrypto.a`：静态库，`.a` = archive；
- `.so`：动态库（shared object）；
- `pthread`：POSIX 线程接口，`-pthread` 是编译/链接开关；
- `rwlock`：读写锁，允许多个读或一个写；
- `realloc`：调整 malloc 出来的内存大小，可能搬移内存；
- `hlt`：x86 的“停机”指令，musl 用它实现 `a_crash()`（故意的非法指令）；
- `cgo`：Go 里 `import "C"` 调用 C；
- `LDFLAGS` / `CFLAGS`：链接参数 / 编译参数；
- `Configure`：OpenSSL 的配置脚本，决定开哪些特性（线程、模块、算法等）。

---

## 9. 附：关键证据（可复现）

```bash
# 1) 库里的线程实现
nm build/8-4-stable/tongsuo-amd64-musl/lib/libcrypto.a | grep -E "threads_(none|pthread)"
#   修复前：threads_none.o
#   修复后：threads_pthread.o

# 2) Configure 的规则
grep -n "disable('static', 'pic', 'threads')" download/src/8-4-stable/Configure
#   1472

# 3) 崩在 musl 分配器
addr2line -f -C -e <崩溃的测试二进制> <PC>
#   get_meta / free.c
```

相关提交：

- `51304b5` fix(build): keep OpenSSL threads enabled in static builds
- `77244a9` build: add a glibc-static SDK target alongside musl
- `b02cb54` docs(sdk): record the musl-static investigation plan
