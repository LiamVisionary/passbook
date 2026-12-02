# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rizzma, Inc.
"""What the window draws from the access record is made safe where it is drawn.

A row is a line of the record file as it was read, and that file is the owner's to write. The
Activity page put a row's `keyCount` into the page as it came, so a row carrying markup for
its count became part of the page, one click away from "open every key for a week" (review,
2026-12-02). Asked of the page's source, since the page is not run here.
"""
from __future__ import annotations

from pathlib import Path

PAGE = (Path(__file__).resolve().parents[1] / "app/ui/index.html").read_text(encoding="utf-8")


def test_a_count_from_the_record_is_a_number_before_it_reaches_the_page():
    assert "const total = row.keyCount || names.length;" not in PAGE
    assert "Math.trunc(Number(row.keyCount))" in PAGE
    # Both Activity lists take `keys` as an array or nothing: an object with a `length` of its own is not one.
    assert PAGE.count("const names = Array.isArray(row.keys) ? row.keys : [];") == 2
    assert "const names = row.keys || [];" not in PAGE


def test_an_agents_own_name_cannot_stop_request_cards_drawing():
    """`AGENT_TINT[p.agent]` for an agent calling itself "constructor" is a function, and destructuring it threw."""
    assert "= AGENT_TINT[p.agent] ||" not in PAGE
    assert "Object.hasOwn(AGENT_TINT, p.agent)" in PAGE


def test_copy_says_the_value_will_be_taken_off_the_clipboard():
    assert "takes it off the clipboard again in a minute" in PAGE
    source = (Path(__file__).resolve().parents[1] / "app/src-tauri/src/main.rs").read_text(encoding="utf-8")
    assert "const CLIPBOARD_SECONDS: u64 = 60;" in source
    assert "org.nspasteboard.ConcealedType" in source and "CURRENT_HOST_ONLY" in source
