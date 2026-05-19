"""Textual TUI for finder."""
from __future__ import annotations

import asyncio
import json
import re

from rich.text import Text
from textual import events
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal
from textual.widgets import (
    Header, Footer, Input, Static, Checkbox, Tree, Button, Log, Select,
)
from textual.widgets.tree import TreeNode

from .config import Config
from .dispatcher import dispatch, MODULES
from .modules import Finding
from .privacy import build_client, scrub_proxy_for_display
from .query import parse_terms, combine, Operator


# Pulled out as a top-level helper so the subclass and the keybind both use it.
# Detail leaves are formatted as "key: value" — we copy the value part.
# Finding lines are formatted as "● Source · kind · value" — we copy the
# trailing value. Fallback is the whole stripped label.
_DETAIL_RE = re.compile(r"^[^:]+:\s*(.+)$")


def _value_from_label(label: str | Text) -> str:
    """Best-guess: extract the value part of a tree leaf label.
    Right-clicking on `url: https://...` should put the URL on the
    clipboard, not the `url: ` prefix. Same for finding lines."""
    plain = label.plain if isinstance(label, Text) else str(label)
    plain = plain.strip()
    # Strip the leading colored badge + bullet if present, e.g. `[2/3] ● `.
    plain = re.sub(r"^\[\d+/\d+\]\s*●\s*", "", plain)
    plain = re.sub(r"^●\s*", "", plain)
    # Finding line: "Source · kind · value" — take the last segment.
    if " · " in plain:
        return plain.rsplit(" · ", 1)[1].strip()
    # Pivot line: "↳ pivot: kind=value" — take value after =.
    if plain.startswith("↳ pivot:") and "=" in plain:
        return plain.split("=", 1)[1].strip()
    # Detail line: "key: value" — take value after colon.
    m = _DETAIL_RE.match(plain)
    if m:
        return m.group(1).strip()
    return plain


class CopyableTree(Tree):
    """Tree that copies the right-clicked node's value to the clipboard.

    Right-click on a line → smart-extracted value to clipboard.
    Right-click + shift   → whole plain-text label.

    Deliberately NO keyboard binding. Earlier versions claimed `c` for
    copy-cursor, but a widget-level letter binding can shadow text-entry
    keys in other widgets (Select dropdown, Input) when focus drifts,
    so we keep the copy gesture mouse-only — Select / dropdowns are
    completely untouched.
    """

    def _line_from_event(self, event: events.Click) -> int | None:
        """Resolve which rendered line was clicked. Textual's renderer
        stamps `meta={"line": N}` onto each row."""
        meta = getattr(event.style, "meta", None) or {}
        line = meta.get("line")
        if isinstance(line, int) and 0 <= line < len(self._tree_lines):
            return line
        h = self.hover_line
        if h is not None and 0 <= h < len(self._tree_lines):
            return h
        return None

    async def _on_click(self, event: events.Click) -> None:
        # Right-click → copy.
        # Anything else: DO NOT call super(). Textual's event dispatcher
        # already invokes `_on_click` on every class in the MRO with the
        # handler defined, so adding our own super() call would trigger
        # Tree._on_click twice per click → two toggles → net zero change
        # (the long-running "left click doesn't expand" bug).
        if event.button == 3:
            event.stop()
            line_idx = self._line_from_event(event)
            if line_idx is not None:
                node = self._tree_lines[line_idx].node
                self._copy_node(node, smart=not event.shift)
            return
        # Fall through silently — Textual will run Tree._on_click for us.

    def _copy_node(self, node: TreeNode, *, smart: bool) -> None:
        label = node.label
        plain = label.plain if isinstance(label, Text) else str(label)
        text = _value_from_label(label) if smart else plain.strip()
        if not text:
            return
        # Textual's copy_to_clipboard emits OSC 52 — works in every
        # modern terminal (iTerm2, kitty, WezTerm, Terminal.app ≥ 26).
        self.app.copy_to_clipboard(text)
        preview = text if len(text) <= 80 else text[:80] + "…"
        self.app.notify(f"copied: {preview}", timeout=2,
                        title="finder", severity="information")


# Submodule toggles — granular data-source controls under each module.
SUBMODULES: tuple[tuple[str, str], ...] = (
    ("dns",            "DNS"),
    ("geo",            "Geo"),
    ("rdap",           "RDAP"),
    ("passive_dns",    "Passive"),
    ("headers",        "Headers"),
    ("mac_vendor",     "OUI"),
    ("gravatar",       "Gravatar"),
    ("crtsh",          "crt.sh"),
    ("subfinder",      "Subdom"),
    ("whois",          "WHOIS"),
    ("social_search",  "Social"),
    ("devices",        "Devices"),
)


class FinderApp(App):
    # All space is allocated. `#results` takes the slack via `1fr`; the log
    # gets a fixed 7 rows because anything longer is noise. The toggle band
    # is dense (one row each, no padding).
    CSS = """
    Screen {
        layout: vertical;
    }
    #banner {
        height: 1;
        background: $boost;
        color: $text;
        padding: 0 1;
    }
    #query-row {
        height: 3;
        padding: 0 1;
    }
    #query {
        width: 1fr;
    }
    .toggle-band {
        height: auto;
        background: $surface;
        padding: 0 1;
        border-bottom: solid $primary 30%;
    }
    .toggle-band Checkbox {
        margin: 0 1 0 0;
        padding: 0;
        border: none;
        height: 1;
        width: auto;
        min-width: 13;
    }
    .toggle-band Static {
        width: 10;
        color: $text-muted;
        height: 1;
    }
    #controls {
        height: 3;
        padding: 0 1;
        background: $surface;
    }
    #controls Button {
        margin: 0 1 0 0;
        min-width: 10;
    }
    #depth-label, #op-label {
        width: auto;
        min-width: 4;
        height: 3;
        content-align: right middle;
        color: $text-muted;
        padding: 0 1;
    }
    #depth {
        width: 8;
    }
    #op {
        /* Wide enough for "AND ▼" plus padding+border. At width 9 the
           collapsed-value box clipped the text and Textual word-wrapped
           it vertically ("A / N / D").
           DO NOT set height here — Textual renders the dropdown overlay
           as part of the Select widget, and a height cap clips the
           popup so clicking the arrow appears to do nothing. */
        width: 14;
    }
    #status {
        height: 1;
        background: $primary 20%;
        color: $text;
        padding: 0 1;
    }
    #results {
        height: 1fr;
        border: round $accent;
    }
    #log {
        height: 7;
        border-top: solid $accent;
        background: $surface;
    }
    """

    BINDINGS = [
        Binding("ctrl+c", "quit", "Quit"),
        Binding("ctrl+s", "run", "Search"),
        # priority=True so the focused Input doesn't eat Ctrl+X (cut shortcut)
        Binding("ctrl+x", "cancel", "Cancel search", priority=True),
        Binding("ctrl+e", "export", "Export"),
        Binding("ctrl+l", "clear", "Clear"),
        Binding("ctrl+g", "toggle_group", "Group by source/lineage"),
    ]

    def __init__(self, cfg: Config) -> None:
        super().__init__()
        self.cfg = cfg
        self._findings: list[Finding] = []
        self._searching = False
        self._last_query: str = ""
        self._group_mode: str = "lineage"  # "lineage" | "source"
        self._per_term_counts: dict[str, int] = {}
        self._worker = None  # current search Worker, set by action_run

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)

        # Single-line banner: egress + DoH state + search egress hint.
        if self.cfg.search_proxy == "direct" and self.cfg.proxy:
            search_egress = "[green]direct[/] (search bypasses proxy)"
        else:
            eff = self.cfg.effective_search_proxy()
            search_egress = (
                "via proxy" if eff else "direct"
            )
            if eff and ("9050" in eff or "tor" in eff.lower()):
                search_egress = "[red]via Tor — Bing/DDG will block[/]"
        yield Static(
            f"egress: [yellow]{scrub_proxy_for_display(self.cfg.proxy)}[/yellow]   "
            f"DoH: [{'green' if self.cfg.use_doh else 'red'}]"
            f"{'on' if self.cfg.use_doh else 'off'}[/]   "
            f"search: {search_egress}",
            id="banner",
        )

        # Query row: input takes all available width.
        with Horizontal(id="query-row"):
            yield Input(
                placeholder='"john smith", "1.2.3.4", "jsmith@gmail.com"   (each term quoted, comma-separated) — Enter to search',
                id="query",
            )

        # Toggle band — input-kind row.
        with Horizontal(classes="toggle-band"):
            yield Static("kinds:")
            for mod_id, label, _ in MODULES:
                yield Checkbox(label, value=True, id=f"tgl-{mod_id}")

        # Toggle band — data-source row.
        with Horizontal(classes="toggle-band"):
            yield Static("sources:")
            for sub_id, sub_label in SUBMODULES:
                yield Checkbox(sub_label, value=True, id=f"sub-{sub_id}")

        # Controls + depth selector.
        with Horizontal(id="controls"):
            yield Button("Search", variant="primary", id="run")
            yield Button("Cancel", variant="error", id="cancel", disabled=True)
            yield Button("Clear", id="clear")
            yield Button("Export", id="export")
            yield Button("All", id="all")
            yield Button("None", id="none")
            yield Static("op:", id="op-label")
            yield Select(
                options=[("OR",  "OR"),
                         ("AND", "AND"),
                         ("ANY", "ANY")],
                value="OR",
                allow_blank=False,
                id="op",
                tooltip=(
                    "OR  — union of every term (raw firehose)\n"
                    "AND — only findings under every term (strict intersection)\n"
                    "ANY — same as OR, but annotates each finding with the\n"
                    "      input terms it came from. Multi-term overlaps sort\n"
                    "      to the top with a [N/M] badge."
                ),
            )
            yield Static("depth:", id="depth-label")
            yield Input(value="1", id="depth", type="integer", tooltip="0-3 (clamped)")

        yield Static("ready. type a query and press Enter.", id="status")
        yield CopyableTree("findings", id="results")
        yield Log(id="log", auto_scroll=True)
        yield Footer()

    # ---- helpers -----------------------------------------------------

    def _log(self, msg: str) -> None:
        self.query_one("#log", Log).write_line(msg)

    def _set_status(self, msg: str) -> None:
        self.query_one("#status", Static).update(msg)

    def _collect_toggles(self) -> set[str]:
        enabled: set[str] = set()
        for mod_id, _, _ in MODULES:
            cb = self.query_one(f"#tgl-{mod_id}", Checkbox)
            if cb.value:
                enabled.add(mod_id)
        for sub_id, _ in SUBMODULES:
            cb = self.query_one(f"#sub-{sub_id}", Checkbox)
            if cb.value:
                enabled.add(sub_id)
        return enabled

    def _depth(self) -> int:
        try:
            return max(0, min(3, int(self.query_one("#depth", Input).value.strip() or "1")))
        except ValueError:
            return 1

    # ---- tree rendering ---------------------------------------------

    def _add_finding_leaf(self, parent: TreeNode, f: Finding) -> None:
        conf_color = {"high": "green", "medium": "yellow",
                      "low": "red", "info": "blue"}.get(f.confidence, "white")
        # Overlap badge — only when we have multiple input terms.
        matched = f.detail.get("_matched_terms") or []
        total = len(self._per_term_counts) or 1
        badge = ""
        if matched and total > 1:
            n = len(matched)
            color = "green" if n == total else ("yellow" if n >= 2 else "red")
            badge = f"[{color}][{n}/{total}][/] "
        label = (
            f"{badge}[{conf_color}]●[/] [b]{f.source}[/b] · {f.kind} · "
            f"{f.value if len(f.value) < 90 else f.value[:90] + '…'}"
        )
        leaf = parent.add(label, expand=False)
        # Show which terms contributed, if we have the annotation.
        if matched and total > 1:
            leaf.add_leaf(f"[magenta]matched terms[/]: {', '.join(matched)}")
        # Detail rows — only those with content. Skip our internal key.
        for k, v in (f.detail or {}).items():
            if k.startswith("_"):
                continue
            if v in (None, "", [], {}):
                continue
            sval = str(v)
            if len(sval) > 240:
                sval = sval[:240] + "…"
            leaf.add_leaf(f"[dim]{k}[/dim]: {sval}")
        # Pivot hints carried by this finding.
        for p in f.pivots:
            leaf.add_leaf(f"[magenta]↳ pivot[/]: {p.kind}={p.value}")

    def _populate_tree(self, findings: list[Finding]) -> None:
        tree: Tree = self.query_one("#results", Tree)
        tree.clear()
        if not findings:
            tree.root.add_leaf("[dim](no results)[/]")
            tree.root.expand()
            return

        if self._group_mode == "source":
            self._populate_by_source(tree, findings)
        else:
            self._populate_by_lineage(tree, findings)
        tree.root.expand()

    def _populate_by_source(self, tree: Tree, findings: list[Finding]) -> None:
        groups: dict[str, list[Finding]] = {}
        for f in findings:
            groups.setdefault(f.source, []).append(f)
        for source in sorted(groups, key=lambda s: (-len(groups[s]), s)):
            node = tree.root.add(
                f"[b]{source}[/]  [dim]({len(groups[source])})[/]",
                expand=False,
            )
            # Overlap-first ordering: findings tagged with more matched
            # terms float to the top. No-op when only one term was searched.
            ordered = sorted(
                groups[source],
                key=lambda f: -len(f.detail.get("_matched_terms") or []),
            )
            for f in ordered:
                self._add_finding_leaf(node, f)

    def _populate_by_lineage(self, tree: Tree, findings: list[Finding]) -> None:
        """Show the BFS pivot graph: root query → its findings, with
        nested queries (pivots) collapsed under the finding that produced them."""
        # Bucket findings by the query that produced them.
        by_query: dict[str, list[Finding]] = {}
        for f in findings:
            by_query.setdefault(f.parent_query or self._last_query, []).append(f)

        # Build the parent->children query graph by depth.
        depth_of: dict[str, int] = {self._last_query: 0}
        for f in findings:
            q_here = f.parent_query or self._last_query
            existing = depth_of.get(q_here)
            depth_of[q_here] = f.depth if existing is None else min(existing, f.depth)
        # All distinct queries (parents) we have findings for.
        all_queries = list(by_query.keys())
        # A query Y is a child of query X if Y appears as `parent_query`
        # on some finding produced by Y, with depth(Y) = depth(X) + 1.
        # Simpler reconstruction: any query in by_query with depth > 0
        # was produced as a pivot — its parent is "whichever query
        # generated a finding whose pivot value == Y". We don't track
        # that perfectly, so just nest by depth instead.
        # Group by depth, sorted.
        by_depth: dict[int, list[str]] = {}
        for q in all_queries:
            by_depth.setdefault(depth_of.get(q, 0), []).append(q)

        # Render root → depth-1 → depth-2 …
        def render_query(parent_node: TreeNode, q: str) -> None:
            fs = by_query.get(q, [])
            count = len(fs)
            depth = depth_of.get(q, 0)
            label = (
                f"[b cyan]{q}[/]  [dim](depth {depth} · {count} finding"
                f"{'s' if count != 1 else ''})[/]"
            )
            qnode = parent_node.add(label, expand=(depth <= 1))
            # Within each query, group findings by source for readability.
            by_src: dict[str, list[Finding]] = {}
            for f in fs:
                by_src.setdefault(f.source, []).append(f)
            for src in sorted(by_src, key=lambda s: (-len(by_src[s]), s)):
                src_node = qnode.add(
                    f"[b]{src}[/] [dim]({len(by_src[src])})[/]",
                    expand=False,
                )
                ordered = sorted(
                    by_src[src],
                    key=lambda f: -len(f.detail.get("_matched_terms") or []),
                )
                for f in ordered:
                    self._add_finding_leaf(src_node, f)

        # Root level + nested depths.
        for d in sorted(by_depth):
            for q in by_depth[d]:
                render_query(tree.root, q)

    # ---- actions -----------------------------------------------------

    async def _run_search(self) -> None:
        if self._searching:
            self._log("already running — ignoring")
            return
        raw = self.query_one("#query", Input).value.strip()
        if not raw:
            self._set_status("[red]enter something to search[/red]")
            return
        terms = parse_terms(raw)
        if not terms:
            self._set_status("[red]no valid terms parsed[/red]")
            return
        depth = self._depth()
        op_widget = self.query_one("#op", Select)
        op: Operator = op_widget.value if op_widget.value != Select.BLANK else "OR"  # type: ignore[assignment]
        self.cfg.enabled_modules = self._collect_toggles()
        self._searching = True
        self._set_buttons_busy(True)
        self._last_query = terms[0] if len(terms) == 1 else f"{op}({', '.join(terms)})"
        self._set_status(
            f"searching [b]{len(terms)}[/b] term{'s' if len(terms) != 1 else ''} "
            f"op=[b]{op}[/] depth=[b]{depth}[/] …  "
            f"([yellow]Ctrl+X[/] or [yellow]Esc[/] to cancel)"
        )
        self._log(f"━━━ terms={terms!r}  op={op}  depth={depth} ━━━")
        self._log(f"enabled: {sorted(self.cfg.enabled_modules)}")

        per_term: dict[str, list[Finding]] = {}
        cancelled = False
        try:
            async with build_client(self.cfg) as client:
                for term in terms:
                    self._log(f"── searching {term!r} ──")
                    try:
                        per_term[term] = await dispatch(
                            term, self.cfg, client,
                            progress=self._log, max_depth=depth,
                        )
                    except asyncio.CancelledError:
                        cancelled = True
                        raise
                    except Exception as e:
                        self._log(f"FATAL on {term!r}: {e!r}")
                        per_term[term] = []
        except asyncio.CancelledError:
            cancelled = True
            self._log("⚠ cancelled — keeping partial results")
        finally:
            # Guaranteed cleanup, even if CancelledError is still in flight.
            # Nothing in here is awaitable, so cancellation can't re-fire.
            try:
                self._findings = combine(per_term, op)
            except Exception as e:
                self._log(f"FATAL during combine: {e!r}")
                self._findings = [f for fs in per_term.values() for f in fs]
            self._per_term_counts = {t: len(fs) for t, fs in per_term.items()}

            sources = {f.source for f in self._findings}
            depths = {f.depth for f in self._findings}
            total_raw = sum(self._per_term_counts.values())
            per_term_summary = ", ".join(
                f"{t!r}={n}" for t, n in self._per_term_counts.items()
            )
            try:
                self._populate_tree(self._findings)
            except Exception as e:
                self._log(f"tree render error: {e!r}")
            prefix = "[red]cancelled.[/]" if cancelled else "[green]done.[/]"
            self._set_status(
                f"{prefix}   "
                f"op=[b]{op}[/]   "
                f"per-term: {per_term_summary}   "
                f"→ [b]{len(self._findings)}[/]   "
                f"raw total {total_raw}, sources {len(sources)}, "
                f"depths {sorted(depths) if depths else '—'}"
            )

            # ── User-facing diagnostics for the "0 findings" case ────────
            if not cancelled and len(self._findings) == 0:
                if total_raw > 0 and op == "AND":
                    # AND is the only operator that can filter everything
                    # out: it demands a finding appear under every term.
                    self._log(
                        f"ℹ op=[b]AND[/] filtered all [b]{total_raw}[/] raw "
                        f"findings — no (kind,value) appeared under every "
                        f"term. Switch to [b]ANY[/] (everything, overlap-tagged)"
                        f" or [b]OR[/] (everything, no tags)."
                    )
                eff = self.cfg.effective_search_proxy()
                if (total_raw == 0 and eff
                        and ("9050" in eff or "tor" in eff.lower())):
                    # Tor egress + zero raw → search engines almost
                    # certainly blocked.
                    self._log(
                        "ℹ Tor exits are blocked by Bing/DDG — "
                        "restart with `--search-direct` to route search "
                        "engines outside Tor (targets still go via Tor)."
                    )
            self._searching = False
            self._worker = None
            self._set_buttons_busy(False)

    def _set_buttons_busy(self, busy: bool) -> None:
        """Flip Search/Cancel enabled state."""
        try:
            self.query_one("#run", Button).disabled = busy
            self.query_one("#cancel", Button).disabled = not busy
        except Exception:
            # If the widgets aren't mounted (e.g. during shutdown), ignore.
            pass

    def action_run(self) -> None:
        self._worker = self.run_worker(
            self._run_search(), exclusive=True, group="search",
        )

    def action_cancel(self) -> None:
        """Cancel an in-flight search. No-op when nothing is running."""
        if not self._searching:
            # Use Esc as a "dismiss" for Select dropdowns etc., so silent no-op.
            return
        w = self._worker
        if w is not None:
            w.cancel()
        # Also blanket-cancel the group so any straggler workers die too.
        self.workers.cancel_group(self, "search")
        self._log("✗ cancel requested")
        # The worker's CancelledError handling in _run_search updates status.

    def action_clear(self) -> None:
        self.query_one("#query", Input).value = ""
        self._findings = []
        self.query_one("#results", Tree).clear()
        self.query_one("#log", Log).clear()
        self._set_status("cleared.")

    def action_toggle_group(self) -> None:
        self._group_mode = "source" if self._group_mode == "lineage" else "lineage"
        self._populate_tree(self._findings)
        self._set_status(f"grouped by [b]{self._group_mode}[/]")

    def action_export(self) -> None:
        if not self._findings:
            self._set_status("[yellow]nothing to export[/yellow]")
            return
        path = "finder-results.json"
        data = [
            {
                "root_query": self._last_query,
                "parent_query": f.parent_query,
                "depth": f.depth,
                "source": f.source,
                "kind": f.kind,
                "value": f.value,
                "confidence": f.confidence,
                "detail": f.detail,
                "pivots": [{"kind": p.kind, "value": p.value} for p in f.pivots],
            }
            for f in self._findings
        ]
        with open(path, "w") as fh:
            json.dump(data, fh, indent=2, default=str)
        self._set_status(f"[green]exported {len(data)} findings → {path}[/]")

    # ---- events ------------------------------------------------------

    def on_button_pressed(self, event: Button.Pressed) -> None:
        bid = event.button.id
        if bid == "run":
            self.action_run()
        elif bid == "cancel":
            self.action_cancel()
        elif bid == "clear":
            self.action_clear()
        elif bid == "export":
            self.action_export()
        elif bid == "all":
            for cb in self.query(Checkbox).results():
                cb.value = True
        elif bid == "none":
            for cb in self.query(Checkbox).results():
                cb.value = False

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id == "query":
            self.action_run()
