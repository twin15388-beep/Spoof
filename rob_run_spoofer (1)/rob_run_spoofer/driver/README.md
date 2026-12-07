# driver/ — kernel-половина

`hwid_filter.c` — WDM-драйвер. **Собран** (`bin/hwid_filter.sys`, 13 996 байт,
PE32+, subsystem native, импорт только `ntoskrnl.exe`), **не подписан, не
загружался**. Ниже — что он делает, что для этого нужно снять с конкретного
билда `ntoskrnl.exe`, и чего в нём сознательно нет.

## Сборка без WDK (то, чем он собран)

WDK даёт две вещи: объявления и `ntoskrnl.lib`. Ни то, ни другое не обязательно:

- `driver/ntddk_min.h` — только те типы и прототипы, которые реально вызывает
  драйвер. Структуры, где важен layout (`UNICODE_STRING`, `DEVICE_OBJECT`, `IRP`,
  `IO_STACK_LOCATION`, `MDL`), расписаны с явными полями, чтобы неверное
  смещение не спряталось.
- `driver/ntoskrnl.def` — имена экспортов, из него `dlltool` делает
  `libntoskrnl.a`. Линкеру нужны только имена и DLL, где они живут.
- `driver/build_mingw.sh` — воспроизводимая сборка.

```
sh driver/build_mingw.sh bin
```

Результат, который проверен на собранном файле:

```
Subsystem  00000001  (NT native)
DLL Name: ntoskrnl.exe     <- единственный импорт
EntryPoint DriverEntry     <- совпадает с символом в .o
0 ссылок на msvcrt / __chkstk / mingw
```

Флаги не для красоты: `-mno-red-zone` (ядро не соблюдает red zone),
`-fno-stack-protector` (нет `__security_cookie`), `-fno-asynchronous-unwind-tables`
(нет SEH, значит нет `.pdata`), `-nostdlib -nostartfiles` (точка входа —
`DriverEntry`). В коде поэтому нет `__try/__except`: вместо них `ProbeForWrite`.

Путь через WDK (`driver/hwid_filter.vcxproj`) остаётся предпочтительным: он
поддерживаемый. mingw-путь существует потому, что у пользователя нет Visual
Studio, и он проверен только на предмет «линкуется и выглядит как драйвер», а не
на загрузку.

## Что уже написано

| Куском | Где | Состояние |
|---|---|---|
| протокол IOCTL | `include/hwid/win/driver_ioctl.h` | написан, общий для C и C++ |
| клиент | `src/win/driver.cpp`, `spoofer driver status\|push\|clear\|prologue` | написан, собирается, к драйверу не подключался |
| детур `NtQuerySystemInformation` | `driver/hwid_filter.c` | **собран** (`bin/hwid_filter.sys`), не подписан, не грузился |
| таблица сигнатур `g_Signatures[]` | там же | **одна строка: build 26300, PrologueLength 14**, снята с `ntoskrnl.exe` 2026-11-26 |

Идея целиком: user-mode пишет два буфера **одинаковой длины** —
`smbios_original.bin` и `smbios_patched.bin` (оба в формате `RawSMBIOSData`:
8-байтный заголовок + таблица структур). Равная длина достигнута тем, что каждая
замена занимает ровно столько же байт, сколько занимало заменяемое значение
(`smbios::make_same_length_request`). Драйвер получает пару через
`IOCTL 0x800`, проверяет, что размеры совпали, и дальше отвечает на
`SystemFirmwareTableInformation('RSMB')` из патченного буфера.

## Протокол

| IOCTL | Имя | Вход | Выход |
|---|---|---|---|
| `0x800` | `HWID_IOCTL_SET_TABLE` | `HWID_SET_TABLE_HEADER` + original + patched | — |
| `0x801` | `HWID_IOCTL_PATCH` | — | — |
| `0x802` | `HWID_IOCTL_CLEAR` | — | — |
| `0x803` | `HWID_IOCTL_STATUS` | — | `HWID_STATUS` |
| `0x804` | `HWID_IOCTL_PROLOGUE` | — | первые 64 байта `NtQuerySystemInformation` |

`SET_TABLE` отвергает пару, если `original_size != patched_size`, если размер
больше 64 КБ, если второй буфер не похож на `RawSMBIOSData` (major 2 или 3,
поле длины сходится с присланным размером, первая структура — тип 0 или 1).

## Три вещи, без которых детур не встанет

1. **Длина пролога.** Первые N байт `NtQuerySystemInformation` должны быть
   целыми инструкциями и не содержать rip-relative и переходов — иначе
   релокация в трамплин невозможна. Для билда 26300 это снято и посчитано
   (см. ниже). Для любого другого билда строки нет, и драйвер принимает
   таблицу, возвращает `signature_match = 0` и **не ставит хук** (fail-closed).
2. **Порядок относительно EAC.** Кто загрузился первым, тот и хукается
   последним. Драйвер должен встать до драйвера EAC, а таблица — уйти до старта
   игры, поэтому `spoofer driver push` запускается из `bin\RUNME.bat` до запуска
   Steam.
3. **PatchGuard.** `NtQuerySystemInformation` — известная tripwire. Инлайн-хук на
   входе живёт до очередной проверки PG; на этом билде не измерялось, сколько
   именно. Если нужна живучесть дольше — точку опускать ниже по пути, туда, где
   данные копируются вызывающему.

## Снятая сигнатура для build 26300 (2026-11-26)

Источник: `C:\Windows\System32\ntoskrnl.exe`, 13 172 176 байт,
TimeDateStamp `0x6674BB5E`, экспорт `NtQuerySystemInformation` по RVA
`0x00A57160` (файловое смещение `0x009D4160`). Снято `bin\PROLOGUE.bat`
(`spoofer prologue-file`), драйвер для этого не нужен.

Разбор `objdump -D -b binary -mi386:x86-64 -M intel`:

| Смещение | Байты | Инструкция | Размер |
|---|---|---|---|
| 0x00 | `40 53` | `push rbx` | 2 |
| 0x02 | `48 83 EC 30` | `sub rsp, 0x30` | 4 |
| 0x06 | `48 8B DA` | `mov rbx, rdx` | 3 |
| 0x09 | `B8 8D 00 00 00` | `mov eax, 0x8D` | 5 |
| 0x0E | `33 D2` | `xor edx, edx` | — первое, что хук не имеет права тронуть |

Итого 14 байт — ровно размер абсолютного прыжка `FF 25 00000000` + адрес.
Ни одна из четырёх инструкций не rip-relative и не переход, поэтому релокация
в трамплин — побайтовое копирование без правок.

**Не проверено:** равенство файловых байт и байт в памяти. Проверка до установки
хука — `bin\DRIVER_STATUS.bat`, поле `prologue[0..3]`: до патча там должно быть
`40 53 48 83`, после — `FF 25`. Если до патча значение другое, строка не
подходит запущенному ядру и драйвер правильно откажется хукать.

### Как снять сигнатуру для другого билда

```
bin\PROLOGUE.bat          (или spoofer prologue-file [путь к ntoskrnl.exe])
```

печатает 64 байта, RVA, build и готовую строку. Дальше граница инструкции после
14-го байта — тем же `objdump`, и строка добавляется в `g_Signatures[]`.
`build` = `RtlGetVersion().dwBuildNumber`, тот же, что печатает `status`.

## Как грузить

Сборка: WDK 10.0.22621+, VS2022, Empty WDM Driver, `km/x64`, добавить
`hwid_filter.c`. Отдельного `.vcxproj` в репозитории нет — собрать проектом.

Проверка без WDK (то, чем этот файл реально прогнан): в `driver/stub/ntddk.h`
лежит минимальный набор объявлений WDM, ровно под этот файл.

```
gcc -std=c11 -Wall -Wextra -Wno-unused-parameter -Wno-multichar \
    -I driver/stub -fsyntax-only driver/hwid_filter.c
```

Это ловит опечатки, несуществующие поля и несовпадение типов. Это **не**
проверка на WDK: `__try/__except` под стабами выключены, семантика
`ExAllocatePool2`, `MmProbeAndLockPages` и IRP-полей не проверена вообще.
Реальная сборка — только WDK.

Загрузка без EV-сертификата = тестовый режим:

```
bcdedit /set testsigning on
```

и `Secure Boot` выключенным в UEFI (иначе тестовый режим не поднимется). После
перезагрузки:

```
sc create RobRunHwid type= kernel binPath= C:\path\hwid_filter.sys
sc start RobRunHwid
```

Затем `bin\DRIVER_PUSH.bat`. Обратный порядок выгрузки: `spoofer driver clear`,
потом `sc stop`. Драйвер с установленным хуком не выгружается (в
`hwid_unload` стоит ранний `return`): снять работающий трамплин из-под чужого
потока — это синий экран, а не чистое завершение.

Тестовый режим сам по себе — заметный признак: `bcdedit` показывает
`testsigning Yes`, EAC это читает. Второй путь — аттестационная подпись
Microsoft под EV-сертификат; третьего нет, `kdmapper` и аналоги детектируются.

## Чего в драйвере нет и почему

### Диск: firmware serial

Один и тот же серийник приходит тремя путями, закрывать надо все три:

| IOCTL | Что внутри | Где серийник |
|---|---|---|
| `IOCTL_STORAGE_QUERY_PROPERTY` (0x2D1400), `PropertyId = 0` | `STORAGE_DEVICE_DESCRIPTOR` | `SerialNumberOffset` |
| `IOCTL_ATA_PASS_THROUGH` / `_DIRECT`, `ATA_IDENTIFY_DEVICE (0xEC)` | 512 байт identify | слова 10–19 serial, 27–46 model |
| `IOCTL_SCSI_PASS_THRU`, CDB `0x12 INQUIRY`, VPD `0x80` | unit serial | хвост ответа |
| `SMART_RCV_DRIVE_DATA (0x7C088)` | legacy ATA | тот же identify |

Точка — `IoAttachDeviceToDeviceStack` на `\Device\Harddisk0\DR0` (выше
`disk.sys`), перехват `IRP_MJ_DEVICE_CONTROL` и подмена исходящего буфера. Если
EAC ходит ниже, своим драйвером в miniport, фильтр выше `disk.sys` его не
увидит. Как именно EAC разговаривает с диском на этом билде — **не измерено**.

Формат подмены должен совпадать по стилю (вендор пишет либо 20 символов, либо 8),
а не только по длине: чекеры валидируют формат.

### TPM и EFI

- TPM EK: `Tbsi_*` / `TBS`, `TPM2_CC_READ_PUBLIC` по EK-хендлу. Подмена — только
  эмуляция ответа, дороже первых двух пунктов.
- EFI NVRAM: `GetFirmwareEnvironmentVariable` → `ExGetFirmwareEnvironmentVariable`
  в ntoskrnl. Точка перехвата — он же.
- CPUID (`ProcessorId` в WMI) не хукается из ядра вообще: это инструкция, её
  видно только через `cpuid`-exit, то есть гипервизором.

Ни один из этих трёх пунктов в `hwid_filter.c` не реализован, и это не
«недоделка», а отдельные подпроекты с отдельными точками.
