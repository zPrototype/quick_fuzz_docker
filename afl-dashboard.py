#!/usr/bin/env python3

import sys
import time
from dataclasses import dataclass
from pathlib import Path

from textual import work
from textual.app import App, ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import Header, Footer, Static, DataTable, Sparkline


DEFAULT_ROOT = Path("/fuzz/findings")
REFRESH_SECONDS = 1.0

# Coverage status combines two signals from AFL, matching how afl-health reports
# them:
#   * +cov age  -- time since the last real edge gain (from plot_data)
#   * find age  -- time since the last new queue entry (last_find)
# gaining:    a new edge within PLATEAU_AFTER seconds.
# saturating: no new edge, but finds still arriving within FINDS_STALE seconds.
# stalled:    neither edges nor finds recently.
PLATEAU_AFTER = 600.0
FINDS_STALE = 900.0


# ----------------------------------------------------------------------
# AFL stats parsing
# ----------------------------------------------------------------------

def read_stats(path: Path) -> dict:
    stats = {}
    try:
        with path.open("r", errors="replace") as f:
            for line in f:
                if ":" not in line:
                    continue
                key, value = line.split(":", 1)
                stats[key.strip()] = value.strip()
    except OSError:
        return {}
    return stats


def number(stats: dict, key: str, default: float = 0.0) -> float:
    """Parse an AFL fuzzer_stats number, tolerating a trailing '%'."""
    try:
        value = str(stats.get(key, default)).strip().rstrip("%").strip()
        return float(value)
    except (TypeError, ValueError):
        return default


def integer(stats: dict, key: str, default: int = 0) -> int:
    return int(number(stats, key, default))


# ----------------------------------------------------------------------
# Formatting
# ----------------------------------------------------------------------

def fmt_num(value) -> str:
    value = int(value)
    if value >= 1_000_000_000:
        return f"{value / 1_000_000_000:.2f}B"
    if value >= 1_000_000:
        return f"{value / 1_000_000:.2f}M"
    if value >= 1_000:
        return f"{value / 1_000:.1f}k"
    return str(value)


def fmt_rate(value) -> str:
    value = float(value)
    if value >= 1_000_000:
        return f"{value / 1_000_000:.2f}M/s"
    if value >= 1_000:
        return f"{value / 1_000:.1f}k/s"
    return f"{value:.1f}/s"


def fmt_duration(seconds) -> str:
    seconds = max(0, int(seconds))
    days, rem = divmod(seconds, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, seconds = divmod(rem, 60)
    if days:
        return f"{days}d {hours:02d}h"
    if hours:
        return f"{hours}h {minutes:02d}m"
    if minutes:
        return f"{minutes}m {seconds:02d}s"
    return f"{seconds}s"


def fmt_age(timestamp) -> str:
    if not timestamp:
        return "never"
    return f"{fmt_duration(max(0, time.time() - timestamp))} ago"


def stability_color(value: float) -> str:
    if value >= 99.0:
        return "green"
    if value >= 95.0:
        return "yellow"
    return "red"


# ----------------------------------------------------------------------
# Model
# ----------------------------------------------------------------------

def read_plot_data(directory: Path, start_time: int) -> tuple[float, float, list, list]:
    """Parse this instance's plot_data.

    Returns (peak coverage value, epoch it was first reached, edges series,
    exec/s series). The coverage value is edges_found if present, else map_size;
    it is only used to find when the campaign-wide peak last advanced. The two
    series feed the sparklines. (0.0, 0.0, [], []) if unknown.
    """
    try:
        with (directory / "plot_data").open("r", errors="replace") as f:
            lines = f.read().splitlines()
    except OSError:
        return 0.0, 0.0, [], []

    if not lines or not lines[0].lstrip().startswith("#"):
        return 0.0, 0.0, [], []

    cols = [c.strip() for c in lines[0].lstrip("#").split(",")]

    if "relative_time" in cols:
        time_idx, unix = cols.index("relative_time"), False
    elif "unix_time" in cols:
        time_idx, unix = cols.index("unix_time"), True
    else:
        return 0.0, 0.0, [], []

    if "edges_found" in cols:
        cov_idx = cols.index("edges_found")
    elif "map_size" in cols:
        cov_idx = cols.index("map_size")
    else:
        return 0.0, 0.0, [], []

    rate_idx = cols.index("execs_per_sec") if "execs_per_sec" in cols else -1

    peak = -1.0
    peak_epoch = 0.0
    edges_series = []
    rate_series = []

    for line in lines[1:]:
        fields = line.split(",")
        if len(fields) <= max(time_idx, cov_idx):
            continue
        try:
            cov = float(fields[cov_idx].strip().rstrip("%"))
            stamp = float(fields[time_idx].strip())
        except ValueError:
            continue
        edges_series.append(cov)
        if 0 <= rate_idx < len(fields):
            try:
                rate_series.append(float(fields[rate_idx].strip()))
            except ValueError:
                pass
        if cov > peak:
            peak = cov
            peak_epoch = stamp if unix else start_time + stamp

    if peak < 0:
        return 0.0, 0.0, [], []

    return peak, peak_epoch, edges_series, rate_series


@dataclass
class Instance:
    name: str
    stats: dict
    queue: int
    crashes: int
    hangs: int
    peak_cov: float
    peak_epoch: float
    cov_series: list
    rate_series: list

    @classmethod
    def load(cls, stats_file: Path):
        stats = read_stats(stats_file)
        if not stats:
            return None
        directory = stats_file.parent
        peak_cov, peak_epoch, cov_series, rate_series = read_plot_data(
            directory, integer(stats, "start_time")
        )
        return cls(
            name=directory.name,
            stats=stats,
            queue=integer(stats, "corpus_count"),
            crashes=integer(stats, "saved_crashes"),
            hangs=integer(stats, "saved_hangs"),
            peak_cov=peak_cov,
            peak_epoch=peak_epoch,
            cov_series=cov_series,
            rate_series=rate_series,
        )


@dataclass
class Campaign:
    instances: dict

    @classmethod
    def load(cls, root: Path):
        instances = {}
        if root.is_dir():
            for stats_file in root.glob("*/fuzzer_stats"):
                instance = Instance.load(stats_file)
                if instance:
                    instances[instance.name] = instance
        return cls(instances)

    def __bool__(self) -> bool:
        return bool(self.instances)

    @property
    def _all(self):
        return self.instances.values()

    @property
    def _best(self):
        # Instance with the longest plot_data history, used for the sparklines so
        # they populate whenever any instance has data, not only main.
        return max(self._all, key=lambda i: len(i.cov_series), default=None)

    @property
    def main_name(self) -> str:
        return "main" if "main" in self.instances else sorted(self.instances)[0]

    @property
    def main(self) -> Instance:
        return self.instances[self.main_name]

    @property
    def total_execs(self) -> int:
        return sum(integer(i.stats, "execs_done") for i in self._all)

    @property
    def total_exec_rate(self) -> float:
        return sum(number(i.stats, "execs_per_sec") for i in self._all)

    @property
    def total_pending(self) -> int:
        return sum(integer(i.stats, "pending_total") for i in self._all)

    @property
    def total_pending_favs(self) -> int:
        return sum(integer(i.stats, "pending_favs") for i in self._all)

    @property
    def total_queue(self) -> int:
        return sum(i.queue for i in self._all)

    @property
    def total_crashes(self) -> int:
        return sum(i.crashes for i in self._all)

    @property
    def total_hangs(self) -> int:
        return sum(i.hangs for i in self._all)

    @property
    def last_cov_epoch(self) -> float:
        peaks = [(i.peak_cov, i.peak_epoch) for i in self._all if i.peak_epoch > 0]
        if not peaks:
            return 0.0
        top = max(cov for cov, _ in peaks)
        return min(epoch for cov, epoch in peaks if cov == top)

    @property
    def edges_found(self) -> int:
        return max((integer(i.stats, "edges_found") for i in self._all), default=0)

    @property
    def total_edges(self) -> int:
        return max((integer(i.stats, "total_edges") for i in self._all), default=0)

    @property
    def start_time(self) -> int:
        starts = [integer(i.stats, "start_time") for i in self._all]
        starts = [s for s in starts if s > 0]
        return min(starts) if starts else 0

    @property
    def max_cycles(self) -> float:
        return max(number(i.stats, "cycles_done") for i in self._all)

    @property
    def cov_series(self) -> list:
        best = self._best
        return best.cov_series if best else []

    @property
    def rate_series(self) -> list:
        best = self._best
        return best.rate_series if best else []

    @property
    def cycles_wo_finds(self) -> int:
        return integer(self.main.stats, "cycles_wo_finds")

    @property
    def max_depth(self) -> int:
        return max(integer(i.stats, "max_depth") for i in self._all)

    @property
    def last_find(self) -> int:
        return max((integer(i.stats, "last_find") for i in self._all), default=0)

    @property
    def last_crash(self) -> int:
        return max((integer(i.stats, "last_crash") for i in self._all), default=0)

    @property
    def last_hang(self) -> int:
        return max((integer(i.stats, "last_hang") for i in self._all), default=0)

    def ordered(self):
        return sorted(
            self.instances.items(),
            key=lambda item: (0 if item[0] == self.main_name else 1, item[0]),
        )


# ----------------------------------------------------------------------
# Dashboard widgets
# ----------------------------------------------------------------------

class Metric(Static):

    def set_value(self, label: str, value: str, color: str = "white"):
        self.update(
            f"[bold #888888]{label:<18}[/]"
            f"[bold {color}]{value}[/]"
        )


# ----------------------------------------------------------------------
# Application
# ----------------------------------------------------------------------

class AFLDashboard(App):

    TITLE = "AFL++ Parallel Campaign"

    CSS = """
    Screen {
        background: #101010;
    }

    Header {
        background: #181818;
        color: cyan;
    }

    Footer {
        background: #181818;
    }

    #campaign {
        height: 1;
        background: #151515;
        color: #888888;
        padding-left: 2;
    }

    .metric_box {
        border: round #444444;
        background: #151515;
        padding: 1;
        margin: 0 1;
    }

    .section_title {
        color: cyan;
        text-style: bold;
        margin-bottom: 1;
    }

    #metrics {
        height: 11;
    }

    #left_metrics {
        width: 1fr;
    }

    #right_metrics {
        width: 1fr;
    }

    #graphs {
        height: 6;
    }

    .graph_box {
        width: 1fr;
        border: round #444444;
        background: #151515;
        margin: 0 1;
        padding: 0 1;
    }

    .graph_label {
        height: 1;
    }

    #coverage_spark {
        height: 2;
    }

    #rate_spark {
        height: 2;
    }

    #coverage_spark > .sparkline--max-color {
        color: #00cc00;
    }

    #coverage_spark > .sparkline--min-color {
        color: #024d02;
    }

    #rate_spark > .sparkline--max-color {
        color: #00cccc;
    }

    #rate_spark > .sparkline--min-color {
        color: #024d4d;
    }

    #instances {
        height: 1fr;
        margin: 0 1;
        border: round #444444;
    }

    DataTable {
        background: #111111;
    }

    DataTable > .datatable--header {
        background: #252525;
        color: cyan;
        text-style: bold;
    }

    #status {
        height: 1;
        background: #151515;
        color: #777777;
        content-align: center middle;
    }
    """

    def __init__(self, root: Path):
        super().__init__()
        self.root = root
        self._last_cov_epoch = 0.0
        self._last_find_epoch = 0.0
        self._campaign_start = None
        self._coverage = 0.0
        self._refreshing = False

    def compose(self) -> ComposeResult:

        yield Header(show_clock=True)
        yield Static(str(self.root), id="campaign")

        with Horizontal(id="metrics"):

            with Vertical(classes="metric_box", id="left_metrics"):
                yield Static("CAMPAIGN", classes="section_title")
                yield Metric(id="run_time")
                yield Metric(id="executions")
                yield Metric(id="exec_rate")
                yield Metric(id="queue")
                yield Metric(id="pending")

            with Vertical(classes="metric_box", id="right_metrics"):
                yield Static("COVERAGE / RESULTS", classes="section_title")
                yield Metric(id="coverage")
                yield Metric(id="edges")
                yield Metric(id="stability")
                yield Metric(id="cycles")
                yield Metric(id="crashes")
                yield Metric(id="hangs")

        with Horizontal(id="graphs"):
            with Vertical(classes="graph_box"):
                yield Static("EDGES OVER TIME", classes="graph_label", id="cov_label")
                yield Sparkline([], summary_function=max, id="coverage_spark")
            with Vertical(classes="graph_box"):
                yield Static("EXEC/s OVER TIME", classes="graph_label", id="rate_label")
                yield Sparkline([], summary_function=max, id="rate_spark")

        yield DataTable(id="instances")
        yield Static("Loading...", id="status")
        yield Footer()

    # ------------------------------------------------------------------
    # Startup
    # ------------------------------------------------------------------

    def on_mount(self):
        table = self.query_one("#instances", DataTable)
        table.add_columns(
            "INSTANCE", "ROLE", "EXEC/s", "EXECUTIONS", "CYCLES",
            "QUEUE", "COV", "STAB", "CRASH", "HANG",
        )
        self._tick()
        self.set_interval(REFRESH_SECONDS, self._tick)

    # ------------------------------------------------------------------
    # Refresh
    # ------------------------------------------------------------------

    def _set_metric(self, widget_id: str, label: str, value: str, color: str = "white"):
        self.query_one(f"#{widget_id}", Metric).set_value(label, value, color)

    def _coverage_trend(self, cov_age: float, find_age: float) -> tuple[str, str]:
        suffix = f"(+cov {fmt_duration(cov_age)} ago)"
        if cov_age <= PLATEAU_AFTER:
            return f"↑ gaining {suffix}", "green"
        if find_age <= FINDS_STALE:
            return f"→ saturating {suffix}", "yellow"
        return f"↓ stalled {suffix}", "red"

    def _update_clock(self):
        now = time.time()

        if self._campaign_start is not None:
            self._set_metric("run_time", "RUN TIME", fmt_duration(now - self._campaign_start))

        if self._last_cov_epoch:
            cov_age = now - self._last_cov_epoch
            find_age = now - self._last_find_epoch if self._last_find_epoch else 0.0
            symbol, color = self._coverage_trend(cov_age, find_age)
            self._set_metric(
                "coverage", "MAP COVERAGE",
                f"{self._coverage:.2f}%  {symbol}", color,
            )

    def _tick(self):
        self._update_clock()
        if not self._refreshing:
            self._refreshing = True
            self._load_campaign()

    @work(thread=True)
    def _load_campaign(self):
        try:
            campaign = Campaign.load(self.root)
        except Exception:
            campaign = Campaign({})
        self.call_from_thread(self._render, campaign)

    def _render(self, campaign: "Campaign"):
        self._refreshing = False

        if not campaign:
            self.query_one("#status", Static).update("[yellow]No fuzzer_stats found[/]")
            return

        now = time.time()
        main = campaign.main

        start = campaign.start_time
        self._campaign_start = float(start) if start else now - integer(main.stats, "run_time")
        self._coverage = number(main.stats, "bitmap_cvg")
        self._last_cov_epoch = campaign.last_cov_epoch
        self._last_find_epoch = float(campaign.last_find)

        self._update_metrics(campaign)
        self._update_table(campaign)
        self._update_status(campaign)
        self._update_graphs(campaign)
        self._update_clock()

    def _update_metrics(self, campaign: Campaign):
        main = campaign.main
        stability = number(main.stats, "stability")

        self._set_metric("executions", "EXECUTIONS", fmt_num(campaign.total_execs), "cyan")
        self._set_metric("exec_rate", "EXEC RATE", fmt_rate(campaign.total_exec_rate), "green")
        self._set_metric("queue", "QUEUE", fmt_num(campaign.total_queue), "cyan")

        pending, favs = campaign.total_pending, campaign.total_pending_favs
        self._set_metric(
            "pending", "PENDING",
            f"{fmt_num(pending)}  ({fmt_num(favs)} fav)" if pending else "0",
            "yellow" if favs else "green",
        )

        found, total = campaign.edges_found, campaign.total_edges
        self._set_metric("edges", "EDGES", f"{found} / {total}" if total else str(found), "cyan")
        self._set_metric("stability", "STABILITY", f"{stability:.2f}%", stability_color(stability))

        wo_finds = campaign.cycles_wo_finds
        cycles = f"{campaign.max_cycles:.0f}"
        self._set_metric("cycles", "CYCLES", f"{cycles}  ({wo_finds} w/o finds)" if wo_finds else cycles)

        crashes = campaign.total_crashes
        self._set_metric(
            "crashes", "CRASHES",
            f"{crashes}   last {fmt_age(campaign.last_crash)}" if crashes else "0",
            "red" if crashes else "green",
        )
        hangs = campaign.total_hangs
        self._set_metric(
            "hangs", "HANGS",
            f"{hangs}   last {fmt_age(campaign.last_hang)}" if hangs else "0",
            "red" if hangs else "green",
        )

    def _update_graphs(self, campaign: Campaign):
        cov = campaign.cov_series
        rate = campaign.rate_series

        self.query_one("#coverage_spark", Sparkline).data = cov
        self.query_one("#rate_spark", Sparkline).data = rate

        peak_edges = int(max(cov)) if cov else campaign.edges_found
        self.query_one("#cov_label", Static).update(
            f"[bold cyan]EDGES OVER TIME[/]   "
            f"[#888888]{campaign.edges_found} / {campaign.total_edges}  (peak {peak_edges})[/]"
        )
        peak_rate = max(rate) if rate else campaign.total_exec_rate
        self.query_one("#rate_label", Static).update(
            f"[bold cyan]EXEC/s OVER TIME[/]   "
            f"[#888888]{fmt_rate(campaign.total_exec_rate)}  (peak {fmt_rate(peak_rate)})[/]"
        )

    def _update_table(self, campaign: Campaign):
        table = self.query_one("#instances", DataTable)
        table.clear()

        for name, inst in campaign.ordered():
            table.add_row(
                name,
                "MAIN" if name == campaign.main_name else "SECONDARY",
                fmt_rate(number(inst.stats, "execs_per_sec")),
                fmt_num(integer(inst.stats, "execs_done")),
                f'{number(inst.stats, "cycles_done"):.0f}',
                fmt_num(inst.queue),
                f'{number(inst.stats, "bitmap_cvg"):.2f}%',
                f'{number(inst.stats, "stability"):.2f}%',
                str(inst.crashes),
                str(inst.hangs),
            )

    def _update_status(self, campaign: Campaign):
        self.query_one("#status", Static).update(
            f"[dim]"
            f"instances: {len(campaign.instances)}   "
            f"main: {campaign.main_name}   "
            f"max depth: {campaign.max_depth}   "
            f"last find: {fmt_age(campaign.last_find)}   "
            f"refresh: 1s"
            f"[/]"
        )


# ----------------------------------------------------------------------
# Main
# ----------------------------------------------------------------------

def main():
    root = Path(sys.argv[1] if len(sys.argv) > 1 else DEFAULT_ROOT)

    if not root.is_dir():
        print(f"Campaign directory does not exist: {root}")
        sys.exit(1)

    AFLDashboard(root).run()


if __name__ == "__main__":
    main()