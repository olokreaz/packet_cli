# packet_cli

CLI для отправки и приёма TCP / UDP / raw пакетов, где **сам пакет строится C++-кодом
из `.cpp`-файла во время работы программы**. Скрипт компилируется двумя способами:

* `--engine jit` — clang frontend внутри процесса → LLVM IR → ORC LLJIT, код исполняется
  сразу, без объектных файлов и без линковки;
* `--engine native` — `clang++ -shared -fPIC` во временный `.so`, затем `dlopen` + `dlsym`.

Исходящий пакет собирает `payload()`, входящий обрабатывает `process_packet()` (то, что она
положила в буфер, уходит обратно отправителю). Обе функции пишут в `pk::Buffer`, который
умеет `push_8b/16b/32b/64b`, сырой указатель + размер, `vector`, `string` и JSON.
Параметры скрипта передаются типизированными аргументами командной строки и доступны как
`ctx->args` и `ctx->json`.

```cpp
#include "packet/script_api.hpp"

extern "C" void payload(pk::Buffer& out, const pk::Ctx* ctx) {
  out.push_16b(0x4d4b).push("hello ").push(ctx->arg_str("name", "world")).push_8b(0);
}

extern "C" void process_packet(const pk::u8* data, pk::usize len, pk::Buffer& out,
                               const pk::Ctx* ctx) {
  out.push("echo:").push(data, len);   // вернётся отправителю
}
```

```bash
packet_cli recv --udp -port 5006 -- examples/udp_echo.cpp
packet_cli -h localhost -port 5006 --udp -- examples/udp_echo.cpp name="bob" count=3 --reply
```

Скрипт нужен не всегда: `--payload`, `--payload-hex` и `--expr` собирают пакет без
файла, а сама компиляция кэшируется по содержимому — повторный запуск того же скрипта
занимает десятки миллисекунд вместо секунды (подробно ниже, «Кэш», «Модули»).

## Сборка под Arch Linux

Всё нужное есть в официальных репозиториях Arch, AUR не нужен:

```bash
sudo pacman -Syu --needed clang llvm cmake ninja git
```

Кто за что отвечает:

| пакет | что даёт |
|---|---|
| `clang` | сам `clang++` и C++-API-заголовки `/usr/include/clang/**` (`CompilerInstance`, `EmitLLVMOnlyAction`, `driver::Driver`) |
| `clang-libs` | `libclang-cpp.so` — тяжёлая библиотека clang; ставится зависимостью `clang` |
| `llvm` | `llvm-config`, `LLVMConfig.cmake` (`/usr/lib/cmake/llvm`) |
| `llvm-libs` | `libLLVM.so` — монолитная LLVM; ставится зависимостью `llvm` |
| `cmake` (≥ 3.20), `ninja` | сборка |

Версия: проверено на **clang/LLVM 23.1.5** и cmake 4.5. Минимум — LLVM 17:
`LLJIT`, `DynamicLibrarySearchGenerator` и `EmitLLVMOnlyAction` появились к 17-й.
Один нюанс переносимости: `src/engine.cpp` включает `llvm/TargetParser/Host.h`
(так `sys::getDefaultTargetTriple()` называется с LLVM 19); на LLVM 17–18 замени
этот include на `llvm/Support/Host.h` — остальной код не меняется.

```bash
git clone git@github.com:olokreaz/packet_cli.git
cd packet_cli
cmake -S . -B build -G Ninja
cmake --build build -j"$(nproc)"
./build/packet_cli --help
```

Пара нюансов именно для Arch:

* Arch собирает clang с `LLVM_LINK_LLVM_DYLIB=ON`, поэтому `libclang-cpp` и `libLLVM`
  совпадают по версии и линковать отдельные LLVM-компоненты не нужно — в `CMakeLists.txt`
  стоит просто `target_link_libraries(packet_cli PRIVATE clang-cpp LLVM)`.
* В `project(... LANGUAGES C CXX)` язык C нужен не для кода: `find_package(LLVM CONFIG)`
  внутри `FindLibEdit` вызывает `check_include_file()` с `.c`, и без включённого C
  конфигурация падает с `try_compile() works only for enabled languages`. C-компилятор —
  обычный `gcc` из `base-devel`; если его нет, укажи clang:
  `cmake -S . -B build -G Ninja -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++`.
* Монолитный `libLLVM.so` весит под сотню мегабайт — первая линковка небыстрая, зато
  потом `build/packet_cli` стартует мгновенно и компилирует скрипты в процессе.

Для тестов (`tests/e2e.sh`, `tests/raw_netns.sh`) нужны `python` (python3), `iproute2`
(`ss`) и `util-linux` (`unshare`) — в обычной системе уже стоят.

### Права на raw-сокеты и захват трафика (`--raw`, `--capture`)

Режимы `--raw` и `capture` требуют `CAP_NET_RAW` или `root` для работы с raw-сокетами и `AF_PACKET`.

При запуске без нужных привилегий `packet_cli` автоматически предложит выдать `CAP_NET_RAW` бинарнику через `sudo setcap`:

```bash
packet_cli capture --port 2281 --proto tcp
# packet_cli: capture requires CAP_NET_RAW or root.
# Set capability automatically via sudo setcap? [Y/n] y
# [sudo] password for user:
# capability set, retrying...
```

Ручной вариант выдать права бинарнику один раз (без необходимости постоянного `sudo`):

```bash
sudo setcap cap_net_raw+eip build/packet_cli
getcap build/packet_cli          # cap_net_raw=eip
```

Альтернатива без изменения бинарника — гонять raw/capture в приватном netns:
`unshare -r -n …` (см. `tests/raw_netns.sh`).

## Сборка на других дистрибутивах

Нужны те же компоненты: `clang` с C++ API (библиотека `libclang-cpp` + заголовки
`clang/**`), `llvm` с `LLVMConfig.cmake`/`llvm-config`, `cmake ≥ 3.20`, `ninja`.
Debian/Ubuntu: `apt install clang llvm-dev cmake ninja-build`, плюс dev-пакет clang
с заголовками — его имя зависит от версии (`libclang-<N>-dev`, библиотека
`libclang-cpp<N>`); проверь, что `/usr/include/clang/CodeGen/CodeGenAction.h`
существует, иначе in-process frontend не соберётся.

## Командная строка

Всё, что стоит **после пути к скрипту**, — аргументы скрипта:

```
packet_cli [-h HOST] [-port PORT] [--udp|--tcp|--raw] [опции] -- SCRIPT.cpp arg1 arg2=...
packet_cli send|recv|run|ir|build [опции] SCRIPT.cpp [arg]...
```

`--` можно не писать, если скрипт — просто первый свободный аргумент. Опции после `--`
разбираются как обычно; флаг, стоящий сразу после `--`, принудительно считается
позиционным (на случай скрипта с именем на дефис).

Типы аргументов определяются по виду значения:

| в командной строке | тип | как читать в скрипте |
|---|---|---|
| `verbose` | флаг (bool true) | `ctx->arg_bool("verbose")` |
| `retry=true` / `retry=false` | bool | `ctx->arg_bool("retry")` |
| `count=3` | int | `ctx->arg_int("count")` |
| `ratio=0.5` | float | `ctx->json["ratio"].number()` |
| `name="foo bar"` | string | `ctx->arg_str("name")` |
| `cfg='{"a":1}'` | json | `ctx->json["cfg"]["a"].integer()` |

Плюс всё это одним объектом лежит в `ctx->json` (`{"count":3,"name":"foo bar"}`), который
разбирается на стороне скрипта классом `pk::Json`. `--json TEXT|@FILE` подменяет
`ctx->json` целиком — удобно гонять один и тот же документ из файла.

## Типизированный конфиг: структура, а не ручной разбор

Руками дёргать `ctx->arg_int("cmd")` в каждом месте не нужно: скрипт объявляет обычную
структуру с дефолтами, а раскладку значений по полям делает `pk::apply` — сам, по именам,
с приведением типов:

```cpp
struct Config {
  pk::u32 magic = 0x57524954;
  pk::u32 code  = 1;
  pk::u32 cmd   = 0x10;
  std::string note = "hello";
  bool verbose = false;

  void bind(const pk::Ctx* ctx) {          // одна строка на все поля
    pk::apply(ctx, {PKF(magic), PKF(code), PKF(cmd), PKF(note), PKF(verbose)});
  }
};

extern "C" void payload(pk::Buffer& out, const pk::Ctx* ctx) {
  Config cfg;      // дефолты из структуры
  cfg.bind(ctx);   // что дали в CLI/JSON — перекрыло их
  ...
}
```

Порядок разрешения значения: **аргумент CLI** (`cmd=0x22`) → **поле `ctx->json`**
(`--json '{"cmd":34}'` или `--json @cfg.json`) → **дефолт в структуре**. Тип берётся из
типа поля: `bool`, любые целые (в т.ч. `pk::u32`, `pk::i64`, hex `0x22` и `0`-префикс),
`double`, `std::string`, `pk::Json` (вложенный документ). Аргументы, которых в структуре
нет, печатаются на stderr как `no config field 'x', argument ignored` — опечатка не
теряется молча.

То есть CLI задаёт только то, что хочешь переопределить; всё остальное — из структуры.
Один и тот же скрипт запускается и с флагами, и с JSON-файлом конфигурации, и вообще без
аргументов.

## Ваншот: отправить один пакет и слушать (`--follow`)

`--follow` (он же `--watch`) отправляет пакет один раз и дальше только печатает всё, что
приходит в ответ, — на том же сокете, без отдельного `recv`:

```bash
./build/packet_cli -h 127.0.0.1 -port 5009 --udp -- examples/xxd_probe.cpp text="PING" --follow
```

- останавливается после `--count N` пакетов или после `--timeout` мс тишины (по умолчанию
  2000), либо когда TCP-пир закрыл соединение;
- каждый пакет проходит тот же путь, что и в `recv`: сначала `process_packet()` скрипта,
  затем встроенный разбор, `--hex` добавляет дамп;
- для TCP поток читается кусками, для UDP — датаграммами.

Для «просто напечатать пакет» в самом скрипте есть `pk::xxd` (offset, hex, ASCII — как
`xxd`/`hexdump -C`):

```cpp
extern "C" void process_packet(const pk::u8* data, pk::usize len, pk::Buffer& out,
                               const pk::Ctx* ctx) {
  std::printf("  reply #%u, %llu bytes\n", ctx->seq, (unsigned long long)len);
  pk::xxd(data, len);          // 00000000  57 52 49 54 ...  |WRIT...|
  pk::xxd(data, len, 8);       // по 8 байт в строке
}
```

## Как работает JIT-путь

1. `clang::driver::Driver` прогоняет обычную командную строку `clang++ ... -emit-llvm -c`
   и отдаёт готовые cc1-аргументы — оттуда берутся triple, sysroot и системные
   include-пути, поэтому `<cstdio>`, `<string>` и libstdc++ в скрипте работают.
2. Эти аргументы уходят в `clang::CompilerInstance` + `EmitLLVMOnlyAction` — получается
   `llvm::Module` в памяти процесса.
3. Модуль отдаётся в `llvm::orc::LLJIT` с `DynamicLibrarySearchGenerator` (разрешает
   `printf`, `snprintf`, `memcpy` в символы хоста). Дальше `lookup("payload")` и
   `lookup("process_packet")`, вызов по указателю.

Три вещи, на которых легко обжечься (все учтены в `src/engine.cpp`):

* `EmitLLVMOnlyAction` должен работать с **вашим** `LLVMContext`, иначе `takeModule()`
  вернёт модуль с уже уничтоженным контекстом;
* LLJIT сам **не** вызывает статические инициализаторы JIT-модуля — CLI вычитывает
  `llvm.global_ctors` и вызывает их вручную;
* на системе с `#include <cstdio>` первый JIT-компил занимает ~0.5–1 с, поэтому `recv`
  сначала открывает сокет и только потом компилирует скрипт — иначе пакеты, пришедшие во
  время компиляции, терялись бы.

## ABI скрипта

`include/packet/script_api.hpp` — единственное, что нужно подключить. Всё `extern "C"`,
длины — `pk::usize` (`uint64_t`), чтобы ABI не зависел от платформы.

```cpp
extern "C" void payload(pk::Buffer& out, const pk::Ctx* ctx);
//   что положили в out — то и уйдёт; пустой буфер = ничего не отправлять

extern "C" void process_packet(const pk::u8* data, pk::usize len,
                               pk::Buffer& out, const pk::Ctx* ctx);
//   необязательная: вызывается на каждый принятый пакет (и на ответ в send --reply).
//   что положили в out — уйдёт обратно отправителю (в recv); пусто = молчим
```

`payload()` обязателен, `process_packet()` — нет.

### `pk::Buffer`

| метод | что делает |
|---|---|
| `push_8b / push_16b / push_24b / push_32b / push_64b` | целые, big endian (сеть) |
| `push_16l / push_32l / push_64l` | целые, little endian |
| `push(const void*, n)` | сырой указатель + размер |
| `push_array(ptr, count)` | массив элементов (`count * sizeof(T)` байт) |
| `push(std::vector<u8>)`, `push(std::vector<char>)` | вектор |
| `push(std::string)`, `push(std::string_view)`, `push(const char*)` | строка |
| `push_json(...)` | то же, что `push`, но по имени видно, что это JSON |
| `fill(byte, n)`, `size()`, `empty()`, `clear()` | заливка, размер, очистка |

Буфер живёт на стороне хоста: скрипт никогда не аллоцирует, только дописывает. Связь —
через маленькую vtable (`pk::BufferVtbl`), поэтому один и тот же заголовок годится и для
JIT-кода, и для `dlopen`-нутого `.so`, и для самого хоста.

### `pk::Ctx`

| поле | смысл |
|---|---|
| `host` | адрес из `-h/--host` |
| `name` | значение `--name` (Host-заголовок, DNS-имя), иначе `host` |
| `port` | порт из `-port` |
| `seq` | номер итерации: растёт при `--repeat` и при каждом приёме |
| `protocol` | 6 = TCP, 17 = UDP, 0 = raw/неизвестно |
| `now_ns` | `CLOCK_MONOTONIC` на момент вызова |
| `args`, `arg_count`, `arg()`, `arg_str/arg_int/arg_bool`, `has_arg()` | аргументы скрипта |
| `json` | все аргументы одним JSON-объектом (или `--json`) |

### `pk::Json`

Мини-парсер без аллокаций до первого `str()`: `operator[]` по ключу и по индексу,
`kind()`, `size()`, `str()`, `integer()`, `number()`, `boolean()`. Годится и для аргументов,
и для JSON-пакетов:

```cpp
pk::Json j(reinterpret_cast<const char*>(data), len);
if (j["type"].str() == "ping") out.push_json("{\"pong\":true}");
```

### Остальное в заголовке

* `pk::Reader` — безопасный разбор (BE/LE, `bytes`, `skip`, `remaining`, `ok()`);
* `pk::Writer` — запись в фиксированный буфер (`be16/be32/patch_be*`): удобно собрать
  датаграмму на стеке и отдать одним `out.push(...)`;
| `pk::xxd(data, len, width)` | печать пакета как `xxd`: offset, hex, ASCII (из `process_packet`) |
| `pk::ipv4_checksum`, `pk::transport_checksum`, `pk::checksum_add/fold`;
* `build_ipv4_udp(...)` — готовая IPv4/UDP-датаграмма с обеими суммами.

## Примеры

| файл | что показывает |
|---|---|
| `examples/udp_echo.cpp` | `payload()` + `process_packet()` с ответом отправителю |
| `examples/json_packet.cpp` | JSON из аргументов в пакет и разбор JSON-ответа |
| `examples/dns_query.cpp` | сборка DNS-запроса по байтам, разбор A-записей в ответе |
| `examples/tcp_http_get.cpp` | HTTP-запрос из `ctx->name`/`path`, разбор строк ответа |
| `examples/raw_udp.cpp` | целая IPv4-датаграмма для `--raw` |
| `examples/wire_echo.cpp` | заголовок `magic/code/cmd/crc` + ping/pong, конфиг-структура из CLI |
| `examples/wire_metrics.cpp` | тот же заголовок + JSON-тело, конфиг из `--json @file` |
| `examples/wire_format.hpp` | общий формат: заголовок 16 байт, CRC-32 IEEE, `put_frame/verify` |
| `examples/xxd_probe.cpp` | ваншот: отправил пакет и печатает ответы через `pk::xxd` |
| `examples/module_echo.cpp` | тот же echo, но через `import pk;` (C++20 module) |
| `examples/split_main.cpp` + `split_helpers.cpp` | скрипт из двух единиц трансляции (`--with`) |

```bash
# echo-сервер и клиент к нему
./build/packet_cli recv --udp -port 5006 -- examples/udp_echo.cpp
./build/packet_cli -h 127.0.0.1 -port 5006 --udp -- examples/udp_echo.cpp name="bob" --reply

# JSON: аргументы уходят документом, сервер отвечает JSON
./build/packet_cli recv --udp -port 5007 -- examples/json_packet.cpp
./build/packet_cli -h 127.0.0.1 -port 5007 --udp -- examples/json_packet.cpp name="bob" count=3 --reply

# настоящий DNS и HTTP
./build/packet_cli -h 1.1.1.1 -port 53 --udp -- examples/dns_query.cpp qname="example.com" --reply
./build/packet_cli -h example.com -port 80 --tcp -- examples/tcp_http_get.cpp --reply

# raw (нужен root или CAP_NET_RAW)
sudo ./build/packet_cli --raw -h 127.0.0.1 -port 9999 -- examples/raw_udp.cpp
sudo ./build/packet_cli recv --raw --raw-proto udp -h 127.0.0.1 -- examples/raw_udp.cpp

# свой заголовок magic/code/cmd/crc: конфиг структурой, crc считает скрипт
./build/packet_cli recv --udp -port 5008 -- examples/wire_echo.cpp
./build/packet_cli -h localhost -port 5008 --udp -- examples/wire_echo.cpp code=7 note="hi" --reply
./build/packet_cli -h 127.0.0.1 -port 5009 --udp -- examples/wire_metrics.cpp \
                  --json '{"metric":"mem","samples":9}' --reply

# предкомпилировать и потом грузить готовый .so
./build/packet_cli build --script examples/udp_echo.cpp --out udp_echo.so
./build/packet_cli run --engine native -- udp_echo.so
```

## Опции

| опция | смысл |
|---|---|
| `SCRIPT.cpp [arg]...` | позиционный скрипт и его аргументы |
| `--script FILE` | то же, но флагом (для `send/recv/run/ir/build`) |
| `-h, --host H` | адрес получателя / адрес bind для `recv` |
| `-p, -port, --port P` | порт |
| `--udp`, `--tcp`, `--raw` | транспорт (по умолчанию udp) |
| `--name NAME` | подсказка скрипту: Host-заголовок, DNS-имя |
| `--json TEXT\|@FILE` | подменить `ctx->json` |
| `--listen` | `recv`: bind + accept (для tcp это режим по умолчанию) |
| `--connect` | `recv/tcp`: подключиться и прочитать то, что пришлют |
| `--reply` | `send`: дождаться ответа и отдать его `process_packet()` |
| `--follow`, `--watch` | `send`: отправить один раз и печатать все приходящие пакеты |
| `--half-close` | `send/tcp`: `shutdown(SHUT_WR)` до чтения ответа |
| `--no-reply` | `recv`: вызвать `process_packet()`, но ничего не отправлять |
| `--count N`, `--timeout MS` | сколько принять и сколько ждать (0 = бесконечно) |
| `--repeat N`, `--delay MS` | повторы отправки и пауза |
| `--raw-proto tcp\|udp` | `recv --raw`: что захватывать |
| `--payload TEXT`, `--payload @FILE`, `--payload -` | отправить эти байты без скрипта |
| `--payload-hex HEX` | то же, но байты заданы в hex (`0x`/пробелы допустимы) |
| `--expr EXPR` | скомпилировать EXPR как тело `payload(out, ctx)` |
| `--with FILE` | ещё одна единица трансляции того же скрипта |
| `--std c++17\|c++20` | стандарт для скрипта (`import pk;` включает c++20 сам) |
| `--watch-script` | `recv`: пересобирать скрипт при изменении, не закрывая сокет |
| `--local ADDR[:PORT]` | локальный адрес-источник для отправки |
| `--stats` | итоговая сводка: пакеты, байты, rtt min/avg/max |
| `--engine jit\|native` | JIT через ORC (по умолчанию) или clang++ `-shared` + dlopen |
| `-O0..-O3`, `-Os`, `-Oz` | оптимизация скрипта (по умолчанию `-O2`) |
| `--cc-arg ARG`, `--include DIR` | дополнительные аргументы clang |
| `--no-cache`, `--cache-dir DIR`, `--clear-cache` | управление кэшем скриптов |
| `--hex`, `--quiet`, `--out FILE`, `-v` | вывод и запись принятых байт в файл |

## Пакет без скрипта: `--payload`, `--payload-hex`, `--expr`

Для «послать вот эти байты» компилировать нечего:

```bash
./build/packet_cli -h 127.0.0.1 -port 5006 --udp --payload "hello" --reply
./build/packet_cli -h 127.0.0.1 -port 5006 --udp --payload-hex "de ad 0xbe 0xef"
./build/packet_cli -h 127.0.0.1 -port 5006 --udp --payload @body.bin   # из файла
printf 'hello' | ./build/packet_cli -h 127.0.0.1 -port 5006 --udp --payload -   # из stdin
```

`--expr` — один expression как тело `payload()`, с полным доступом к `pk::Buffer` и `pk::Ctx`:

```bash
./build/packet_cli -h 1.1.1.1 -port 53 --udp \
    --expr 'out.push_16b(0x1234).push_32b(ctx->port)'
```

Сгенерированный исходник лежит в каталоге кэша под хешем своего текста, поэтому одна и
та же команда во второй раз берётся из кэша, как обычный скрипт.

## Кэш скомпилированных скриптов

Компиляция не повторяется, если входные данные не изменились. Кэш включён по умолчанию,
ключ — **содержимое**, а не время модификации:

* SHA/xxh3-128 по байтам скрипта, абсолютный путь (влияет на `__FILE__` и резолв
  `#include`), флаги (`-O2`, `--std`, `--cc-arg`, `-I` по порядку), triple, версия
  LLVM/clang;
* рядом с объектом лежит сайдкар с зависимостями, полученный от самого clang
  (`DependencyOutputOpts`): скрипт плюс каждый заголовок, который был реально открыт.
  На старте хеши сравниваются — правка `wire_format.hpp` или `script_api.hpp`
  инвалидирует кэш, хотя сам скрипт не менялся;
* изменение mtime/`touch` ничего не инвалидирует (проверяется содержимое), а
  `git checkout` не даёт ложных попаданий.

Запись атомарная: `<key>.bc.tmp.<pid>` → `rename`, рядом `.<key>.deps`. Половины файла
читатель не увидит, два параллельных запуска просто пишут одно и то же. Ошибки компиляции
не кэшируются — диагностика всегда свежая.

```bash
PK_CACHE_DIR=/tmp/pk ./build/packet_cli run -- examples/udp_echo.cpp      # 0.5-1.3 s, промах
PK_CACHE_DIR=/tmp/pk ./build/packet_cli run -- examples/udp_echo.cpp      # ~0.04 s, попадание
./build/packet_cli -v --  script.cpp        # # engine: jit (... cache 1/1 -> ORC LLJIT)
./build/packet_cli --clear-cache            # снести всё
./build/packet_cli --no-cache  --  script.cpp
./build/packet_cli --cache-dir /tmp/pk --  script.cpp
```

Каталог по умолчанию: `$PK_CACHE_DIR`, иначе `$XDG_CACHE_HOME/packet_cli`, иначе
`~/.cache/packet_cli`. Для кэша JIT в каталоге лежат три вида файлов: `jit/` (биткод
скрипта + зависимости), `pcm/` (модуль `pk` — см. ниже) и `expr/` (исходники `--expr`).

## Модули

Два независимых смысла, оба про «скрипт — это не один файл».

### C++20 module: `import pk;`

Вместо `#include "packet/script_api.hpp"` можно написать `import pk;` — packet_cli
определяет это по тексту скрипта, сам включает C++20 и сам собирает
`packet/pk.cppm` в precompiled-модуль (`.pcm` + объект с телами inline-функций),
один раз, в том же кэше:

```cpp
#include <cstdio>
import pk;                       // вместо #include "packet/script_api.hpp"

extern "C" void payload(pk::Buffer& out, const pk::Ctx* ctx) {
  out.push_16b(0x4d4b).push("module ").push(ctx->arg_str("name", "world")).push_8b(0);
}
```

```bash
./build/packet_cli run -v -- examples/module_echo.cpp
# # engine: jit (... c++20, import pk, cache 0/1 -> ORC LLJIT)
```

Первый запуск платит за сборку модуля (~2 s в кэш), дальше импорт дешевле на порядок:
разбор заголовка вместе с libstdc++ — 0.5–1.3 s, десериализация `.pcm` — ~0.06 s. Для
скриптов, которые вы запускаете десятки раз, это заметнее, чем даже кэш биткода.

Ограничение одно: макросы через границу модуля не переходят, поэтому вместо
`PKF(name)` в модульном скрипте пишется `pk::field("name", name)`. Модуль строится
тем же `clang++`, что указан в сборе (`PK_DEFAULT_CLANGXX`), и лежит в
`<cache>/pcm/<hash>/{pk.pcm,pk.o}`.

### Несколько `.cpp` в одном скрипте: `--with`

Хелперы можно держать отдельным файлом — он компилируется как своя единица трансляции
и попадает в тот же JIT, так что обычные extern-функции и линковка не нужны:

```bash
./build/packet_cli run -- examples/split_main.cpp --with examples/split_helpers.cpp
```

Каждая единица кэшируется отдельно (`cache 2/2`), `build` сшивает их в один `.so`
(`clang++ -shared a.cpp b.cpp`), `ir` печатает IR каждого модуля с заголовком-путём.

## Вывод структур без макросов и вызов помощи по скрипту

### Автоматический вывод обычных структур через `pk::print`

Никаких специальных макросов или ручного описания каждого поля не требуется. `pk::print(obj)` или `pk::print(&obj)` использует возможности C++20 (structured binding / compile-time reflection над aggregate-структурами), чтобы автоматически разобрать структуру и вывести её поля:

```cpp
#include "packet/script_api.hpp"

struct Inner {
  int x = 100;
  std::string label = "nested";
};

struct PacketHeader {
  int code = 1;
  Inner inner;
  std::vector<int> tags = {10, 20};
};

extern "C" void payload(pk::Buffer& out, const pk::Ctx* ctx) {
  PacketHeader hdr;
  pk::print(hdr);   // выведет: { 1, { 100, "nested" }, [10, 20] }
  pk::print(&hdr);  // выведет: { 1, { 100, "nested" }, [10, 20] }
}
```

### Разбор атрибутов `PK_BIND` / `PK_DESC` и `packet_cli script.cpp --help`

Для описания CLI-параметров и помощи по скрипту можно аннотировать поля и структуры C++ атрибутами:

```cpp
#include "packet/script_api.hpp"

struct PK_DESC("Настройки подключения") ServerConfig {
  PK_BIND("port") PK_DESC("Порт сервера (по умолчанию 8080)") int port = 8080;
  PK_BIND("host") PK_DESC("Адрес хоста") std::string host = "127.0.0.1";
};
```

Запуск справки по скрипту через AST-анализатор Clang:

```bash
packet_cli run examples/struct_print_auto.cpp --help
```

Выведет список зарегистрированных параметров, их типы и описания:

```text
Options for script 'examples/struct_print_auto.cpp':
  port             int              (bind: port)
      Порт сервера (по умолчанию 8080)
  host             std::string      (bind: host)
      Адрес хоста
```

## Живая перезагрузка: `--watch-script`

`recv` может пересобирать скрипт на ходу, не закрывая сокет:

```bash
./build/packet_cli recv --udp -port 5006 --count 0 --timeout 0 \
    --watch-script -- examples/udp_echo.cpp
```

Перед обработкой каждого пакета проверяются mtime/size скрипта и всех заголовков,
которые он прочитал (список берётся из кэша зависимостей). Файл изменился — скрипт
перекомпилируется, сокет, счётчики и буферы остаются. Если новая версия не собирается,
в stderr уходит диагностика clang, а **продолжает работать старая** — половина правки
не роняет слушателя.

## Статистика: `--stats`

```bash
./build/packet_cli -h 127.0.0.1 -port 5006 --udp -- examples/udp_echo.cpp \
    --repeat 5 --reply --stats
# stats: tx 5 packets/40 bytes, rx 5 packets/45 bytes, rtt min/avg/max 71/88/120 us
```

`recv` в конце печатает, сколько принято, и отдельно — если цикл закончился по тишине:

```
# packet_cli recv --udp -port 5006 --timeout 300
idle for 300 ms, 0 packet(s) received
```

`--timeout 0` означает «ждать вечно» (и для `recv`, и для `--reply`, и для `--follow`),
`--timeout 300` на тишине завершается с кодом 0 — это не ошибка. Раньше «0 = бесконечно»
было только в документации; теперь так и работает.

## Нюансы, проверенные на практике

* `--raw` требует root или `CAP_NET_RAW`; без них команда падает с внятным сообщением.
* UDP-сокеты включают `SO_BROADCAST`, поэтому `-h 255.255.255.255` работает без
  предварительного `setsockopt` руками; `--local ADDR` привязывает источник (нужно для
  мультикаста и многоадресных хостов).
* Таймаут в `recv` — не ошибка: тишина в течение `--timeout` завершает цикл с кодом 0
  и строкой `idle for N ms`. `--timeout 0` — ждать вечно.
* Полузакрытие TCP (`--half-close`) по умолчанию выключено: часть серверов и
  балансировщиков считает `SHUT_WR` сразу после запроса обрывом клиента и отвечает
  пустотой.
* IPv4-адреса пробуются раньше IPv6: в средах, где IPv6-маршрут «есть, но чёрный»,
  иначе получается вечный connect.
* Ответ на `send --reply` проходит через `process_packet()`; обратно он не отправляется
  (отвечать умеет только `recv`), об этом печатается пометка.
* Скрипт и хост делят один процесс: `abort()` или необработанное исключение в скрипте
  роняют CLI.

## Тесты

```bash
ctest --test-dir build --output-on-failure   # то же, что два скрипта ниже
bash tests/e2e.sh          # аргументы, JSON, udp/tcp, кэш, модули, --with, --watch-script
bash tests/raw_netns.sh    # raw-режим в приватном network namespace (нужен unshare)
```

`e2e.sh` не требует root и внешней сети: поднимает локальные udp/tcp-серверы на python,
гоняет оба движка, проверяет попадания в кэш, правку исходника, `import pk;`, склейку
двух `.cpp`, `--payload*`/`--expr`, коды возврата `recv` и живую перезагрузку скрипта
(включая случай, когда новая версия не компилируется).
