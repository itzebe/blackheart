"""Acceptance bar for Go deserialization reachability triage.

The identical ``make([]T, n)``-from-a-wire-length shape is a *remote* DoS in
exactly one place. On the real Abelian node the three ``go-unbounded-varint-make``
leads split into: ``wire/msgblock.go`` (reachable from the ``submitsimplifiedblock``
RPC handler -> REMOTE), ``sdkapi/*`` (client library the server never runs ->
CLIENT_SDK) and ``blockchain/ctautchainio.go`` (reads a node-written DB blob ->
DB_INTERNAL). This test pins that classification for a self-contained tree.
"""

from __future__ import annotations

from pathlib import Path

from blackheart.ingest import evaluate_go, ingest_go
from blackheart.ingest.golang_reach import BOUNDED, GoReachIndex

GO_MOD = "module example.com/fx\n\ngo 1.23\n"

SERVER = '''package rpc

import (
	"io"

	"example.com/fx/wire"
)

func handleSubmitSimplifiedBlock(r io.Reader) {
	wire.DecodeSimplified(r)
}
'''

WIRE = '''package wire

import "io"

func ReadVarInt(r io.Reader) (uint64, error) {
	var b [1]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return 0, err
	}
	return uint64(b[0]), nil
}

func DecodeSimplified(r io.Reader) []byte {
	n, err := ReadVarInt(r)
	if err != nil {
		return nil
	}
	return make([]byte, n)
}
'''

SDK = '''package sdkapi

import "io"

func ReadVarInt(r io.Reader) (uint64, error) {
	var b [1]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return 0, err
	}
	return uint64(b[0]), nil
}

func ClientDecode(r io.Reader) []byte {
	n, err := ReadVarInt(r)
	if err != nil {
		return nil
	}
	return make([]byte, n)
}
'''

CHAINIO = '''package blockchain

import "bytes"

func ReadVarInt(r *bytes.Reader) (uint64, error) {
	b, err := r.ReadByte()
	if err != nil {
		return 0, err
	}
	return uint64(b), nil
}

func loadSpendJournal(blob []byte) []byte {
	r := bytes.NewReader(blob)
	n, err := ReadVarInt(r)
	if err != nil {
		return nil
	}
	return make([]byte, n)
}
'''

BOUNDED_SRC = '''package wire

import "io"

func DecodeBounded(r io.Reader) []byte {
	n, err := ReadVarInt(r)
	if err != nil {
		return nil
	}
	if n > 65535 {
		return nil
	}
	return make([]byte, n)
}
'''


def _tree(tmp_path: Path) -> Path:
    (tmp_path / "go.mod").write_text(GO_MOD, encoding="utf-8")
    for sub, filename, src in (
        ("rpc", "server.go", SERVER),
        ("wire", "decode.go", WIRE),
        ("sdkapi", "client.go", SDK),
        ("blockchain", "ctautchainio.go", CHAINIO),
    ):
        d = tmp_path / sub
        d.mkdir(parents=True, exist_ok=True)
        (d / filename).write_text(src, encoding="utf-8")
    (tmp_path / "wire" / "bounded.go").write_text(BOUNDED_SRC, encoding="utf-8")
    return tmp_path


def _unbounded_leads(tmp_path: Path):
    report = ingest_go(_tree(tmp_path))
    leads = [f for f in evaluate_go(report) if f.rule == "go-unbounded-varint-make"]
    return report, {f.function: f for f in leads}, leads


def test_the_same_deserialize_shape_is_classified_by_reachability(tmp_path):
    report, by_func, leads = _unbounded_leads(tmp_path)
    # all three decoders must fire the rule ...
    assert {"DecodeSimplified", "ClientDecode", "loadSpendJournal"} <= set(by_func)
    # ... and be told apart by reachability, not by hand.
    assert by_func["DecodeSimplified"].reachability == "REMOTE"
    assert by_func["ClientDecode"].reachability == "CLIENT_SDK"
    assert by_func["loadSpendJournal"].reachability == "DB_INTERNAL"


def test_a_remote_lead_outranks_an_otherwise_equal_local_one(tmp_path):
    _, _, leads = _unbounded_leads(tmp_path)
    # Same severity ("high"); triage puts the REMOTE lead first.
    assert leads[0].function == "DecodeSimplified"
    assert leads[0].reachability == "REMOTE"
    # and the local ones follow, DB before client SDK (rank ordering).
    order = [f.function for f in leads]
    assert order.index("loadSpendJournal") < order.index("ClientDecode")


def test_the_bound_is_recognised_as_an_honest_decoder(tmp_path):
    report = ingest_go(_tree(tmp_path))
    bounded = {f.name: f for f in report.functions}.get("DecodeBounded")
    assert bounded is not None
    assert GoReachIndex(report).classify(bounded) == BOUNDED
    # and the rule itself stays silent for it (a bound suppresses the lead).
    fired = {f.function for f in evaluate_go(report) if f.rule == "go-unbounded-varint-make"}
    assert "DecodeBounded" not in fired


def test_reachability_is_exported_in_the_flag_dict(tmp_path):
    _, by_func, _ = _unbounded_leads(tmp_path)
    assert by_func["DecodeSimplified"].as_dict()["reachability"] == "REMOTE"
