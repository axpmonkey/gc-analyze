# gc-analyze

`gc-analyze` reads Java garbage collection (GC) logs and shows what the collector did to your
application: how long it was stopped, how full the heap was, and whether memory use keeps
growing. Use it to investigate application stalls, frequent Full GCs, or a JVM that seems to be
running out of heap.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/timeline-dark.png">
  <img src="docs/images/timeline-light.png" alt="The gc-analyze window. The timeline shows heap use rising towards the 4 GB maximum, Full GCs coming closer together and taking longer, then a JVM restart.">
</picture>

*The pictures on this page show an invented log: a slow memory leak, then back-to-back Full GCs and
a restart.*

It gives you:

- **Findings**, each with its evidence, a confidence level and, where there is one, a suggested
  action. Related findings are linked into one short account of what led to what.
- **An interactive timeline** of heap use, pauses, Full GCs and JVM restarts.
- **Reports** as a web page, Markdown or JSON.

It reads logs from Java 8 and from JDK 9 and later, written by the G1, Parallel, CMS or Serial
collector. Logs are analyzed on your own computer and are never uploaded. You do not need Java.

## Choose how to run it

| | Best for | You need |
|---|---|---|
| [**Windows program**](#windows-program) | Most people: open a log, explore the timeline, export a report | 64-bit Windows 10 (1809 or later) or Windows 11 |
| [**Terminal, with uv**](#run-from-a-terminal-with-uv) | macOS and Linux, scripts, monitoring and custom limits | [uv](https://docs.astral.sh/uv/) |

Both use the same analysis, so with the same settings they reach the same conclusions. The
[window can also be installed with uv](#the-window-on-macos-linux-or-windows) on macOS and Linux.

## Windows program

### Download and start

1. Download `gc-analyze-gui.exe` from the
   [latest release](https://github.com/axpmonkey/gc-analyze/releases/latest). It is one file:
   there is nothing to install, and it does not need Python.
2. Optional but recommended: check the download. In PowerShell, in the folder you saved it to:

   ```powershell
   (Get-FileHash .\gc-analyze-gui.exe -Algorithm SHA256).Hash
   ```

   Compare the result with `gc-analyze-gui.exe.sha256` on the release page. Upper and lower case
   do not matter.
3. Double-click the file. It is not code-signed, so Windows SmartScreen may warn you. If the
   checksum matches, choose **More info**, then **Run anyway**.

To update, download the new release and replace the file. To remove the program, delete the file.

### Open a log

Use any of these:

- Choose **Open** (Ctrl+O).
- Drag a log onto the window.
- Drag a log onto the `gc-analyze-gui.exe` icon.
- Start it from a terminal: `.\gc-analyze-gui.exe "C:\Logs\Java App\gc.log"`

Select rotated files (`gc.log.0`, `gc.log.1`, ...) **together**; they are put in time order for you.
Gzip-compressed files open directly. Open the logs of one JVM at a time. See
[Supply the right files](#supply-the-right-files).

### Find your way around

The line at the top gives the overall status, then the collector, the number of pauses, the
longest pause, the share of time paused and any GC lines that were not understood.

| Status | Meaning |
|---|---|
| **No warnings** | Nothing passed a warning limit. When observation is limited (short log, startup only, or missing data), the badge notes the confidence level; check **Data Notes** for what the log could not show. |
| **Warnings** | At least one measurement passed a warning limit. |
| **Critical** | At least one finding needs prompt attention. |

| Tab | Question it answers |
|---|---|
| **Timeline** | When did it happen, and what were the heap, spaces, rates and pauses doing at the time? |
| **Overview** | What is wrong, what are the headline KPIs, what is the evidence, and what should I do? Also has data notes, parsing coverage, JVM restarts and JVM settings. Click any timestamp to jump to it on the timeline. |
| **Pauses** | How long are the pauses, and which latency bucket costs the most downtime? Defaults to SLA buckets sized by **Time paused** (with **Pause count** and **Custom width** toggles). |
| **Causes** | What triggered the collections, and which cause cost the most time? |
| **Memory** | How full did the heap and each space get against configured max (`-Xmx`) or peak committed? Is memory use rising? |
| **Events** | What are the details and raw log lines of each pause? Search or filter (`Full GCs`, `Failures`, `> Warning`, `CPU stalls`), select a row to read its raw GC log record, or double-click to see it on the timeline. |

![The Overview tab: Critical status, headline KPI cards, and summary with clickable timestamps that jump to the timeline.](docs/images/summary-tab.png)

### Use the timeline

- **Zoom** with the mouse wheel and **drag** to move. **Reset zoom** (Ctrl+0) shows the whole log.
- **Hover over a pause** to read its time, kind, cause, length, heap before and after, failure or
  CPU-stall flags, and line in the log. When many pauses share one spot, you see the longest;
  zoom in to separate them.
- **Click a pause** to open the bottom **Pause Inspector** with every parsed metric and the raw
  GC log lines around that pause.
- **Switch series and overlays on and off** in the list on the left. A greyed-out switch means the
  log has no data for it; hold the pointer over it for the reason.
- **Log scale** makes short pauses readable next to very long ones. **Metaspace** opens in its own
  auto-scaled panel (MiB or GiB) so class metadata growth is never flattened against a multi-GiB
  heap.

**Preset** at the top of the left sidebar has ready-made views:

| Preset | Shows |
|---|---|
| **Overview** | Heap use, max heap, all GC pauses and non-GC safepoints, Full GC lines, GC failures, threshold lines, and JVM restarts |
| **Memory leak** | Heap after GC, heap floor and its trend, old generation, metaspace, Full GC lines, detected changes, threshold lines, and JVM restarts |
| **Long pauses** | Every pause and non-GC safepoint, share of time paused, Full GC lines, GC failures, concurrent cycles, detected changes, threshold lines, and JVM restarts |
| **Promotion & allocation** | Young, survivor, old, allocation rate and promotion rate (MiB/s), Full GC lines, GC failures, and JVM restarts |
| **Everything** | All series and overlays |

The **heap floor** is the memory still in use after collections that clear out the old generation.
It is the best sign in a GC log of how much memory the application really holds. With some
collectors it measures the old generation only, and the switch is then named for that.
**Threshold lines** draw horizontal reference lines for the pause warning limit,
`-XX:MaxGCPauseMillis` (when logged), and G1 IHOP / CMS initiating occupancy.

### Analyze part of the log

Use **Select range** to drag a highlighted brush across an incident (showing live pause count,
P99/P95, max pause, and % paused as you drag), or zoom in directly, then choose **Analyze range**.
Every tab, the status and the exported report then cover only that time range, and the line at the
top starts with **Only** and that range. **Whole log** returns to the full analysis.

- When the log covers the same hours one day earlier, **Overview** compares the two.
- A short range can leave out what a finding needs. A memory trend, for example, needs at least
  three samples over an hour. Read the whole log before you decide that a problem is absent.
- The log needs dates. For a log with JVM uptime only, set **JVM start time** in **Settings…** to
  enable range analysis.

### JVM restarts

When a log covers more than one run of the JVM, the window opens the latest one. Use **Run** to
choose another, or **All runs** to see them on one timeline with each restart marked and the gap in
the log shaded. Logs that record only JVM uptime have no **All runs** choice, because their runs
cannot be placed on one clock. See [JVM restarts](#analyze-rotated-files-and-jvm-restarts) for what
a restart can and cannot tell you.

### Export a report

Choose **Export** (Ctrl+S). The report covers the JVM run and
the time range you are analyzing.

| Format | Use it for |
|---|---|
| **Web page** (`.html`) | Sending to other people. One file with KPI cards, findings, tables and a timeline picture; opens in any browser. |
| **Web page without log file names** (`.html`) | The same, with each file name replaced by `log 1`, `log 2`, ... |
| **Markdown** (`.md`) | Tickets and wikis; has every table row and clickable reference links. |
| **JSON** (`.json`) | Scripts and dashboards. |

![The web page report: status and headline KPI cards at the top, followed by the summary, what happened, what to do, and a timeline picture.](docs/images/web-report.png)

The ending of the file name decides the format, so check that it matches the format you chose.

Read a report before you share it. The web page and Markdown show the log's file name but never its
folder; the JSON report has the full path. Dates, JVM settings and quoted log lines stay in every
format, even in the web page without file names.

### Settings in the window and what only the terminal can do

The window starts with the `server` limits. Select a **Workload** to reanalyze the whole selected
run, or choose **Settings…** in the toolbar to supply a **Max heap (`-Xmx`)**, a **JVM start
time** (for uptime-only logs), or custom single-pause and post-GC heap warning/critical limits.

Use [the terminal](#run-from-a-terminal-with-uv) to:

- analyze a time window given as exact ISO 8601 times (`--start`, `--end`)
- set custom P99 or GC overhead limits (`--p99-*`, `--overhead-*`), `--full-gc-streak`, or
  `--min-rate-window`
- print focused terminal views (`--section`, `--full`) or a `<= 5 KB` Markdown `--brief`
- export every pause as JSON Lines (`--export-events`), or run the analysis from a script or
  monitoring check

## Read the findings

**What Happened** appears when the log shows both ends of a chain: memory that stays in use after
collections, and Full GCs that ran because the heap was short of room. It lists the steps in order,
and **What to Do** gives the advice once. Each step restates a measurement. The order is how a heap
runs out of room; it does not prove what the application did. The separate findings follow, with
their evidence.

**Pauses became longer** (or shorter) reports a lasting change in one kind of pause, with the time
it began and the figures before and after.

- It compares both the typical and the slowest pauses, and leaves out the first 10 minutes of JVM
  uptime.
- It needs at least 120 pauses of that kind, a change of at least 1.5 times and 0.05 s, and a
  difference that holds in nearly all of the log on each side. A short spike does not count.
- It is a warning only when pauses became longer, now reach half the P99 warning limit (0.5 s by
  default, 2.5 s with `--workload batch`), and the log covers at least 24 hours on each side.
  Otherwise it is information.
- The finding says so when a daily or weekly load pattern could also explain the change.

## Work through a problem

Start with **What Happened** at the top of **Overview**, or with the first finding when the report
has no such section. Click any timestamp to confirm it on the timeline, or click a pause to read
its raw GC log record. A GC log shows what the collector did and when. It does not show which
objects or code used the memory, so use it to decide where to look next.

| What you see | Where to look | What it can mean |
|---|---|---|
| The application froze | **Events**, sorted by **Pause** (or filtered to **> Warning** / **CPU stalls**). Compare the time with the freeze. | A pause at that moment explains it. If there is none, enable **Non-GC safepoints** on the timeline and check **Safepoint timing**, then look outside GC: locks, CPU, disk or a slow dependency. |
| It is slow, but no single pause is long | **Timeline**, **Long pauses** or **Promotion & allocation** preset | Many short pauses add up. Compare the allocation rate, promotion rate, and the size of the young generation. |
| Full GCs are frequent | **Causes** | Under heap pressure, see how much memory each one frees. `System.gc()` points to code or a tool asking for them; `Metadata GC Threshold` points to class metadata, not the heap. |
| Full GCs run back to back and free little | **Timeline**: heap before and after each one | The heap is nearly full of objects still in use. Expect long stalls or an `OutOfMemoryError`. Raise the heap or find what holds the memory. |
| Memory might be leaking | **Timeline**, **Memory leak** preset; **Memory** tab | A heap floor that keeps rising under steady load suggests growing retention. Confirm with a class histogram or heap dump. A floor that rises and then levels off is often a cache filling. |
| The JVM restarted | **JVM Restarts** in **Overview** | Back-to-back Full GCs just before the end suggest memory trouble. The log cannot tell a crash from a planned restart. |

This is what growing retention looks like in the **Memory leak** view. The orange points are the heap
floor: each Full GC leaves more memory in use than the one before, from 703 MiB to 2.85 GiB in about
7 hours, while **Metaspace** scales cleanly in MiB in its own panel below.

![The Memory leak view: the heap floor after each Full GC climbs steadily along its trend line while Metaspace plots in its own MiB panel.](docs/images/memory-leak-view.png)

Three habits prevent wrong conclusions:

- **Judge memory by what is left after a GC, not before it.** A healthy heap fills up between
  collections, so a sawtooth is normal. Its low points matter, above all after Full GCs.
- **Look at the worst minutes, not only the average.** A JVM paused 0.5% of the day may have been
  stopped for most of one five-minute period.
- **Check what is missing.** **Data Notes** lists what the log could not show, and **Parsing
  Coverage** shows how many GC lines were understood.

## Run from a terminal with uv

### Install the command

1. Install uv.

   On Windows, in PowerShell:

   ```powershell
   powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"
   ```

   On macOS or Linux:

   ```sh
   curl -LsSf https://astral.sh/uv/install.sh | sh
   ```

   For other methods, see the
   [uv installation guide](https://docs.astral.sh/uv/getting-started/installation/).

2. Install gc-analyze. This needs [Git](https://git-scm.com/):

   ```sh
   uv tool install git+https://github.com/axpmonkey/gc-analyze
   ```

   Without Git, install a release from its zip file instead:

   ```sh
   uv tool install https://github.com/axpmonkey/gc-analyze/archive/refs/tags/v7.4.1.zip
   ```

   uv selects a supported Python (3.14 or 3.15) and downloads it if none is installed.

3. Check the installation:

   ```sh
   gc-analyze version
   ```

   If the command is not found, run `uv tool update-shell` and open a new terminal.

To upgrade an installation made with Git, run `uv tool upgrade gc-analyze`. To upgrade one made from
a zip file, install the new release's zip file. To remove either, run
`uv tool uninstall gc-analyze`.

To run it once without installing it:

```sh
uvx --from git+https://github.com/axpmonkey/gc-analyze gc-analyze analyze gc.log
```

### The window on macOS, Linux or Windows

Add the `gui` extra to install the window as well as the command:

```sh
uv tool install "gc-analyze[gui] @ git+https://github.com/axpmonkey/gc-analyze"
gc-analyze-gui gc.log
```

### Analyze a log

```sh
gc-analyze analyze /path/to/gc.log
```

By default, the terminal shows a concise **triage view** starting with a KPI scorecard (status,
throughput/worst 5 minutes, latency, post-GC floor, and allocation/promotion), followed by the
summary, linked story, findings, pause distribution, timeline (with inline bars), and top pauses
(with log line numbers and judged CPU stall tags). Pass `--full` for every detail table and
appendix, or `--section` to focus on one chapter (`triage`, `all`, `summary`, `findings`,
`latency`, `memory`, `config`):

```sh
gc-analyze analyze /path/to/gc.log --full
gc-analyze analyze /path/to/gc.log --section memory
```

On Windows, quote a path that contains spaces:

```powershell
gc-analyze analyze "C:\Logs\Java App\gc.log"
```

The [exit code](#exit-codes) gives the overall result: `0` when nothing needs attention, `1` for
warnings, `2` for critical findings, and `3` when the log could not be analyzed.

This excerpt comes from a short Java 8 CMS log in which the old generation filled before
concurrent cycles could finish:

```text
## Summary

- **Status:** CRITICAL - ACTION REQUIRED
- **Pauses:** 142 (54 Young, 6 Full, 43 Initial Mark, 39 Remark)
- **Time in GC pauses:** 848 ms. Pause share of the observed pause span 14.32% (too short to assess sustained overhead)
- **Longest pause:** 26 ms (Full, Allocation Failure) at 2026-11-18T10:54:04.537+00:00
- **Full GCs:** 6 (4 Allocation Failure, 2 System.gc())

## Findings

- [CRITICAL] CMS fell back to stop-the-world collections [high confidence]. 4 CMS concurrent mode failure(s) - old gen filled before the concurrent cycle finished
- [WARNING] GC pauses take 14.3% of the observed pause span [high confidence]. 0.848 s paused in 5.92 s
- [INFO] Full GCs are being requested explicitly [high confidence]. 2 Full GC(s) not caused by heap pressure (2 System.gc()), 0.042 s paused in total
```

## Get a useful log

The report can only be as complete as the log. If you can choose the JVM's logging options, these
give the most complete report. Adjust the path and rotation sizes to suit.

Java 8:

```text
-Xloggc:/path/to/gc.log -XX:+PrintGCDetails -XX:+PrintGCDateStamps -XX:+PrintGCTimeStamps
-XX:+PrintGCApplicationStoppedTime -XX:+PrintCommandLineFlags
-XX:+UseGCLogFileRotation -XX:NumberOfGCLogFiles=10 -XX:GCLogFileSize=50M
```

JDK 9 and later:

```text
-Xlog:gc*,safepoint:file=/path/to/gc.log:time,uptime,level,tags:filecount=10,filesize=50m
```

- Datestamps (`-XX:+PrintGCDateStamps` or the `time` decorator) give each pause a clock time,
  which time windows and event export need.
- Stopped-time and safepoint lines show application stops that are not GC pauses.
- `-XX:+PrintCommandLineFlags` records the maximum heap and marks each JVM start.
- On Java 8, `-XX:+PrintHeapAtGC` adds the survivor-space occupancy needed to detect premature
  promotion.

### Supply the right files

- **One JVM at a time.** Supply the log files of one JVM, including its rotated files. Analyze
  files from different collectors or different JVMs separately.
- **Compressed files.** Gzip-compressed files, such as `gc.log.3.gz`, are read directly.
- **Large files.** Files are read line by line and are never held in memory, so memory use
  depends on the number of GC pauses, not on the file size. A multi-gigabyte `catalina.out` is
  fine.
- **Startup lines.** Keep the JVM startup lines at the top of the log when you can. They record
  the maximum heap and the JVM configuration that several findings depend on.
- **Clock time.** Logs with datestamps and logs with only JVM uptime are both supported. A time
  window or an event export needs clock time: use a log with datestamps, or supply the JVM start
  time with `--jvm-start` in the terminal.

### Tomcat `catalina.out`

Without `-Xloggc`, Java 8 writes GC records to standard output, which Tomcat sends to
`catalina.out`. Analyze that file directly: application lines are ignored, including text that
another thread wrote into the middle of a GC record.

Such a split record is recovered only when it has a datestamp (`-XX:+PrintGCDateStamps`). With
uptime alone, the start of the record cannot be told apart from digits the application wrote,
so the record is reported as not parsed rather than given a guessed time.

## Supported Java versions and collectors

`gc-analyze` reads GC logs from HotSpot-based JDKs: Oracle JDK and OpenJDK builds such as
Eclipse Temurin, Amazon Corretto, Azul Zulu, and the Red Hat build of OpenJDK. It supports
**Java 8** and **JDK 9 and later**, and detects the log format and the collector automatically.

### Collectors

| Collector | Selected by | Java 8 | JDK 9 and later |
|---|---|---|---|
| G1 | `-XX:+UseG1GC` | Supported | Supported |
| Parallel | `-XX:+UseParallelGC` | Supported | Supported |
| Parallel with Serial Old | `-XX:+UseParallelGC -XX:-UseParallelOldGC` | Supported | Through JDK 14 (removed in JDK 15) |
| CMS (ParNew with Concurrent Mark Sweep) | `-XX:+UseConcMarkSweepGC` | Supported | Through JDK 13 (removed in JDK 14) |
| Serial | `-XX:+UseSerialGC` | Supported | Supported |
| ParNew with Serial Old | `-XX:+UseParNewGC` | Supported | Removed in JDK 9 |

If no collector is selected, the JVM chooses one. With at least 2 CPUs and 1792 MB of memory,
Java 8 chooses Parallel and JDK 9 and later choose G1. With less, both choose Serial. The JVM
counts only the CPUs and memory a container is limited to, so a Tomcat container limited to one
CPU runs Serial unless a collector is selected.

### Not supported

| Log | Result |
|---|---|
| ZGC, including Generational ZGC | Rejected with an error that names the collector |
| Shenandoah | Rejected with an error that names the collector |
| Epsilon | Rejected with an error that names the collector, when the log's startup lines name it |
| Eclipse OpenJ9 and IBM Semeru verbose GC logs (`-Xverbosegclog`, XML) | Not recognized as a GC log |
| Java 7 and earlier | Not tested; do not rely on the results |

### Log formats and options

| JDK | Logging | Options that are understood |
|---|---|---|
| Java 8 | `-Xloggc:<file>` with `-XX:+PrintGCDetails`, or `-XX:+PrintGC` alone. Without `-Xloggc`, GC records go to standard output, which Tomcat writes to `catalina.out`. | `-XX:+PrintGCDateStamps`, `-XX:+PrintGCTimeStamps`, `-XX:+UseGCLogFileRotation`, `-XX:+PrintGCApplicationStoppedTime`, `-XX:+PrintHeapAtGC`, `-XX:+PrintTenuringDistribution`, `-XX:+PrintAdaptiveSizePolicy`, `-XX:+PrintCommandLineFlags` |
| JDK 9 and later | Unified logging: `-Xlog:gc*`, or `-Xlog:gc` for less detail | Any decorators (`time`, `utctime`, `uptime`, `uptimemillis`, `uptimenanos`, `timemillis`, `timenanos`, `pid`, `tid`, `level`, `tags`), file rotation (`filecount`, `filesize`), and `safepoint` lines |

A Java 8 log written with `-XX:+PrintGC` alone gives pause times and heap sizes, but it often
does not name the collector and has no generation sizes.

## Terminal tasks

### Save the report

Write the full report as Markdown, as well as showing it in the terminal:

```sh
gc-analyze analyze gc.log --output gc-report.md
```

Write one web page to email or open in any browser:

```sh
gc-analyze analyze gc.log --html gc-report.html
```

The page has the full report and a picture of heap use and pauses over time. It is a single file
with no scripts, and opening it loads nothing from the internet. To make a PDF, print it and
choose **Save as PDF**. Tables with over 200 rows are shortened, and their titles say so; the
Markdown report has every row.

The page shows the log's file name but never its folder. Add `--hide-log-names` to leave the name
out too. Dates, JVM settings and quoted log lines stay in, so read the page before sharing it.

Write a short Markdown summary (at most about 5 KB) for an incident record:

```sh
gc-analyze analyze gc.log --brief --output gc-brief.md
```

Without `--output`, `--brief` writes the summary to standard output.

Write the report as JSON for scripts and dashboards:

```sh
gc-analyze analyze gc.log --json gc-report.json
gc-analyze analyze gc.log --json - | jq .status
```

The JSON holds the status, exit code, diagnosis, linked story, findings, all summary figures, the JVM runs,
and the parsing coverage. Each percentage sits next to a field that names what it is a
percentage of, such as `heap.max_heap_source`. `schema_version` changes whenever the layout
changes. With `--json -`, only the JSON goes to standard output; status messages go to standard
error.

The terminal, HTML, Markdown, brief, and JSON reports all come from the same analysis, so they always
agree. Output files are replaced in one step, so a reader never sees a half-written file. The
destination directory must already exist.

### Analyze rotated files and JVM restarts

Pass rotated files together, in any order. They are ordered by the times they record:

```sh
gc-analyze analyze gc.log.0 gc.log.1 gc.log.2.current
```

Rotated files of one JVM stay one run, including Java 8 files that repeat the JVM startup lines
at the top of each file. A new JVM run starts when:

- the uptime goes back to zero,
- the process id changes (unified logs with both the `pid` and `tid` decorators), or
- JVM startup lines appear between two pauses.

Each JVM run becomes a numbered **segment**, listed in the **JVM Runs Found** table. Only the
latest run is analyzed unless you choose another:

```sh
gc-analyze analyze gc.log --segment 1
gc-analyze analyze gc.log --segment all
```

With `--segment all`, rates use the combined time of all runs, heap limits are shown for each
run, and the retention trend uses the latest run. Runs logged with uptime only cannot be placed
on one time line, so the timeline and the worst-period figures are left out for them.

**JVM Restarts** lists each step from one run to the next: when the new JVM started, the gap in
the log, how long the earlier run had been up, its heap and old generation after its last GC, and
whether its log ends in back-to-back Full GCs or in the middle of a collection. Restarts are
information only and do not change the status or exit code. What a GC log cannot show:

- **Why the JVM ended.** A crash, a kill and a planned restart look the same.
- **Exact downtime.** The gap runs from the earlier run's last log line to the new JVM's start,
  and an idle JVM logs nothing. Without uptime in the log, the new run's first line stands in for
  its start.
- **Runs without a pause.** A JVM that ended before its first GC pause is not counted.

Pass the logs from before and after a restart together when each run writes its own file. Runs that
overlap in time, such as logs from two servers, are reported as separate JVMs, not a restart.

### Investigate a time window

Give the window in ISO 8601, preferably with a UTC offset:

```sh
gc-analyze analyze gc.log --start 2026-11-10T14:00:00-05:00 --end 2026-11-10T14:30:00-05:00
```

- Either boundary can be used alone.
- With both boundaries, the report also compares the same window 24 hours earlier, when the
  logs reach back that far.
- A time without an offset uses the log's offset. Log datestamps without an offset are read as
  UTC.
- A pause counts if it overlaps the window. Its full duration counts toward percentiles and the
  longest pause; only the part inside the window counts toward the pause share.
- When the log does not cover the whole window, the report shows the period it does cover and
  labels the pause share accordingly. Coverage does not prove that every rotated file or record
  is present.

For a log with uptime only, supply the JVM start time, including its offset:

```sh
gc-analyze analyze gc.log --jvm-start 2026-11-10T08:00:00-05:00
```

### Supply the maximum heap

If the log does not record the maximum heap, supply the JVM's `-Xmx` value. Without it, heap
percentages use the committed heap.

```sh
gc-analyze analyze gc.log --max-heap 4g
```

### Change the limits

Choose the profile that fits your latency goals. The existing `server` and `batch` limits
are unchanged. Each cell gives the warning and critical levels respectively.

| Workload | Single pause or non-GC stop ≥ | P99 GC pause > | GC pause share > |
|---|---|---|---|
| `server` (default) | 5 s / 30 s | 1 s / 5 s | 10% / 20% |
| `low-latency` | 200 ms / 1 s | 50 ms / 200 ms | 5% / 10% |
| `web` | 1 s / 5 s | 200 ms / 1 s | 10% / 20% |
| `batch` | 60 s / 300 s | 5 s / 10 s | 10% / 20% |
| `batch-sensitive` | 60 s / 120 s | 5 s / 15 s | 15% / 30% |

For example, use the web profile and warn about an individual pause at 750 ms.

```sh
gc-analyze analyze gc.log --workload web --pause-warning-ms 750
```

Overrides must be positive and the warning must be lower than the critical limit.
The summary shows the effective policy. The pause impact table groups full events by
duration. A pause exactly on a boundary goes in the longer band. The peak count uses
a rolling minute within each JVM run.

The analyzer reports elapsed pause share even for short observations when measurable.
Sustained overhead alerts require at least 60 seconds per observed run and coverage of
the requested interval. Individual long pauses and collector failures are still checked.
Observation confidence describes the available sample. Finding confidence describes the
evidence for one diagnosis. Review missing records and startup activity before tuning.

A P99 warning needs at least 100 pauses. Each kind of pause with at least 100 samples is also
checked on its own, so many short pauses cannot hide a slower kind.

The other limits are in the [option reference](#option-reference).

### Export pauses for a timeline

```sh
gc-analyze analyze gc.log --export-events gc.events.jsonl --host app-03
```

The export holds one JSON object per analyzed pause. It needs clock time: add `--jvm-start` for
a log with uptime only. It can be combined with `--output` and with a time window or segment.

| Field | Content |
|---|---|
| `ts` | The time the log gave the pause, in UTC: its start in Java 8 logs, its end in unified logs |
| `duration_ms` | Pause duration in milliseconds |
| `level` | `WARN` for heap-pressure Full GCs and collection failures, `INFO` otherwise. It is independent of the report's status. |
| `attrs` | Pause kind, cause, heap sizes in KB, JVM uptime, segment number, pause start and end in UTC, and any failure flags |
| `ts_raw`, `tz_source` | The timestamp as logged, and where its time zone came from |
| `host`, source file and line, message | Where the pause came from, and a readable summary |

## Option reference

Run `gc-analyze analyze --help` for the same list.

| Option | Purpose | Default |
|---|---|---|
| `--full` | Print every detail table and appendix in the terminal (default is triage view) | off |
| `--section` VIEW | Terminal chapter to show: `triage`, `all`, `summary`, `findings`, `latency`, `memory`, `config` | `triage` |
| `--output`, `-o` FILE | Write the report as Markdown | |
| `--brief` | Write a short Markdown summary instead of the full report | |
| `--html` FILE | Write the report as one web page, with a timeline picture | |
| `--hide-log-names` | With `--html`, write `log 1` instead of the log file name | |
| `--json` FILE | Write the report as JSON (`-` for standard output) | |
| `--export-events` FILE | Write one JSON line per pause | |
| `--host` NAME | Host name to put in exported events | |
| `--start`, `--end` TIME | Analyze only this time window (ISO 8601) | whole log |
| `--segment` RUN | JVM run to analyze: `latest`, `all`, or a run number | `latest` |
| `--jvm-start` TIME | JVM start time, for logs with uptime only | |
| `--max-heap` SIZE | Maximum heap when the log does not record it, such as `4g` | from the log |
| `--workload` NAME | Workload profile from the table above | `server` |
| `--pause-warning-ms`, `--pause-critical-ms` | Single stop limits in milliseconds | Profile |
| `--p99-warning-ms`, `--p99-critical-ms` | P99 limits in milliseconds | Profile |
| `--overhead-warning`, `--overhead-critical` | GC pause share limits in percent | Profile |
| `--heap-warning` PERCENT | Occupancy right after a Full GC (or comparable collection) that warns | `80` |
| `--heap-critical` PERCENT | Occupancy right after a Full GC (or comparable collection) that is critical | `95` |
| `--full-gc-streak` COUNT | Heap-pressure Full GCs within 5 minutes that make a streak finding | `3` |
| `--min-rate-window` MINUTES | Log length needed before per-hour rates and rate warnings are shown | `60` |
| `--verbose`, `-v` | Show parsing details for each file | |
| `--profile` | Show where the analysis spent its time | |
| `--profile-output` FILE | Save the profiling data to a file | |

## Understand the report

Sections appear only when the log holds the data they need. Each finding has a severity,
evidence, a confidence, and a suggested action with a documentation reference. Advice follows
the JDK in the log: a Java 8 log gets Java 8 documentation and only flags that Java 8 accepts.

| Report item | Meaning |
|---|---|
| **Status** | The most severe finding. The summary also lists measurements the log could not provide. |
| **Pauses** | Stop-the-world collections and GC phases by kind, such as Young, Mixed, Full, or Remark. |
| **P50 / P95 / P99 / P99.9** | Pause durations at the 50th, 95th, 99th, and (when `>= 1,000` pauses) 99.9th percentiles. P50 is the median; P99/P99.9 show the slow tail. Check the sample count and the longest pause too. |
| **Time in GC pauses / pause share** | Time spent in logged GC pauses, and its share of the time basis named in the summary. |
| **Worst 1, 5, and 15 minutes** | The stretches with the highest pause share, which show incidents that an average over the whole log hides. |
| **Top longest pauses** | Slowest individual pauses with heap before/after, old-gen occupancy, log line (`L1234`), and (for pauses with `real >= 0.1 s`) CPU parallelism and stall tags (`high sys`, `off-CPU`). |
| **Allocation & promotion** | Estimated allocation rate, promotion rate, and promotion share of allocation (when comparable). |
| **Heap after GC** | Memory in use after a collection. After a young collection, this can include old garbage that has not been collected yet. |
| **Highest post-Full-GC occupancy** | Memory in use right after a Full GC, as a share of that run's maximum heap when known. |
| **Full GC streaks** | Heap-pressure Full GCs back to back (3 within 5 minutes by default). A warning when each still frees memory; critical ("memory thrashing") when they free little and leave the heap nearly full. A streak only during JVM start-up (the first 10 minutes of uptime) is information. |
| **Full GC causes** | Heap pressure, explicit requests, metaspace, other known triggers, or unknown. Only heap-pressure causes count toward heap-pressure rates and streaks. |
| **Post-GC occupancy trend** | Comparable post-collection samples in one JVM run. A sustained rise is a reason to look at what the application retains. |
| **Safepoint timing** | Time to reach safepoints and time spent at them, where logged, with stops that were not GC pauses. |
| **Timeline** | Pauses, time paused, longest pause, Full GCs, and heap in equal time slices. |
| **Data Notes / Parsing Coverage** | Missing measurements, assumptions, and GC lines that were not understood. Coverage describes every supplied file, even when a segment or window is selected. |

- Without a time window, the time basis runs from the start of the first pause to the end of
  the last.
- Per-hour rates need at least 60 minutes of log by default; shorter logs show counts instead.
- Heap percentages use the maximum heap when known and the committed heap otherwise; the report
  names which. Old-generation percentages use the old generation's capacity where it is logged.
- Pauses whose logged sizes contradict each other, such as heap after GC above the committed
  heap, are counted under **Data limits** and left out of heap figures. Their pause times still
  count.

### Measurement limits

- The sum of full event durations (`overall_pauses.total`) preserves the logged durations.
  Elapsed pause time (`total_gc_time_sec`) clips pauses to the selected window and counts
  overlapping intervals once per run. Rounded timestamps can make successive pauses overlap.
- Sizes use binary units. JSON field names ending in `_kb` and `_mb` still represent KiB and MiB.
  Allocation estimates use changes in occupancy between pauses per second outside GC.
  The period table compares allocation, mean heap freed per collection and old occupancy
  within a single run. Check that the allocation basis matches before comparing rates.
- G1 old and humongous region counts include unused space. Growth in region footprint
  cannot measure exact promoted bytes. Near-full survivors can also accompany normal aging.
  Check the age distribution and tenuring threshold before changing survivor sizes.

### Interpret the retention assessment

The retention trend compares like with like within one JVM run: memory in use after Full GCs,
after completed G1 mixed collections, or in the old generation after CMS sweeps. It needs at
least three samples over at least an hour, with one in the middle third of that period. The
first 10 minutes of uptime are left out.

- Samples after G1 mixed collections and CMS sweeps can include objects that are no longer
  used. A G1 mixed sequence cut off by the end of the log is marked unconfirmed.
- Heap after a young collection is only an upper bound on the memory in use, so it never
  establishes a trend on its own.
- G1 retention uses post-collection heap occupancy. Separate region metrics describe footprint.

A growth verdict requires at least five comparable samples, a material increase and a trend
test. With eight or more samples, the analyzer compares the earlier and later slopes to flag
a plateau, slowing growth or acceleration. These patterns are heuristics. A plateau can be
consistent with cache warmup. Check the workload and compare heap histograms under similar load.

With at least ten samples, a lag-one correlation check on detrended residuals screens for
dependence. If its absolute value exceeds 1.96 divided by the square root of the sample count,
the report withholds the p-value, slope interval and extrapolation. A descriptive rise or
decline then requires five consecutive groups with medians moving in the same direction.
The report also withholds forecasts for incomplete inputs, partial windows and changes
in growth rate. Already observed saturation can still be reported.

A sustained rise or a sudden step is evidence to compare with load, deployments, caches, and
retained objects. High occupancy after Full GCs can show heap pressure even when there are too
few samples for a trend.

## Exit codes

The exit codes follow the convention used by monitoring checks (OK, WARNING, CRITICAL, UNKNOWN),
so a monitoring system can run `gc-analyze` as a check.

| Code | Meaning |
|---|---|
| `0` | The analysis found nothing that needs attention. Informational findings may be present. |
| `1` | A warning finding, or more than 1% of the GC lines were not understood. |
| `2` | A critical finding. |
| `3` | The log could not be analyzed: a command-line error, a missing, unreadable, or unsupported log, or an output file that could not be written. |

Reports and exports are written before the command exits with `1` or `2`, so a script should
keep the exit code and read the report.

## Troubleshooting

| Problem | What to check |
|---|---|
| Windows blocks the program | It is not code-signed. Check its SHA-256, then choose **More info** and **Run anyway**. On a managed computer, your IT team may have to allow it. |
| The window says it could not analyze the log | Read the reason it gives, then check that the file is from a [supported collector](#collectors). |
| A switch on the timeline is greyed out | The log does not record that data. Hold the pointer over the switch for the reason, and see [Get a useful log](#get-a-useful-log). |
| **Analyze range** is greyed out | Zoom in or use **Select range** on the timeline first. A log with JVM uptime only has no dates to select a range by; set **JVM start time** in **Settings…** or add datestamps to the JVM's logging options. |
| An exported file has the wrong format | The ending of the file name decides the format: use `.html`, `.md` or `.json`. |
| uv reports `Git executable not found` | Install Git, or [install from the zip file](#install-the-command). |
| `gc-analyze` is not found | Run `uv tool update-shell`, then open a new terminal. |
| `uv` is not found | Open a new terminal, then follow the PATH instructions from the uv installer. |
| Unsupported format, or no usable GC events | Check that the file is an uncompressed or gzip-compressed text GC log from a collector and JDK in [Supported Java versions and collectors](#supported-java-versions-and-collectors). The error shows samples of lines that were not understood. |
| Incomplete parse | Review **Parsing Coverage** and its sample lines; missing records can change counts and conclusions. Use `--verbose` for details on each file. |
| A time window or export needs clock time | Supply `--jvm-start` in the terminal (or **JVM start time** in **Settings…** in the window) with the JVM's start time and UTC offset, or use a log with datestamps. |
| Heap percentages use the committed heap | Supply the maximum heap with `--max-heap` in the terminal (or **Max heap** in **Settings…** in the window), or include the JVM startup lines that record it. |
| The retention trend is not assessed | **Data Notes** and **Post-GC occupancy trend** show which samples were available and why they were not enough. |

## How accuracy is verified

Besides tests with sample logs, the maintainer's test suite includes logs written by real
Eclipse Temurin JVMs on Linux. For each run, the JVM also recorded every collection it performed
and the memory its threads allocated. The tests check the analyzer's pause counts, Full GC
causes, JVM runs, maximum heap, and allocation rate against that record.

| JDK | Collectors run |
|---|---|
| Java 8 | G1, Parallel, Parallel with Serial Old, CMS, Serial, ParNew with Serial Old |
| JDK 11 | G1, Parallel, Parallel with Serial Old, CMS, Serial |
| JDK 17, 21, 25 | G1, Parallel, Serial |

The runs also cover:

- **Java 8 logging:** `PrintGC`-only logs, rotated files, and GC output mixed into `catalina.out`.
- **CMS under stress:** concurrent mode failures, promotion failures, and young collections
  that escalated to Full GCs.
- **Unified logging:** several decorator sets and rotated files.
- **Other cases:** two JVM runs in one file, logs cut off mid-record, and a ZGC log, which is
  rejected.

JDKs 9, 10, 12 to 16, 18 to 20, and 22 to 24 use the same unified logging and are supported,
but their logs were not part of these tests.

## Work on the code

```sh
git clone https://github.com/axpmonkey/gc-analyze.git
cd gc-analyze
uv run gc-analyze analyze /path/to/gc.log
uv run --extra gui gc-analyze-gui /path/to/gc.log
```

## License

gc-analyze is under the [MIT license](LICENSE): you may use, change and share it, including
commercially, as long as the copyright notice stays with it.

The Windows program also contains Python, Qt for Python (LGPL v3) and other open-source packages,
each under its own license. Their license texts are in `THIRD-PARTY-LICENSES.txt`, published
beside the program. If you pass the program on, pass that file and `LICENSE.txt` on with it.
