import csv
import hashlib
import sys
from pathlib import Path
from types import SimpleNamespace as NS

import pytest
import sys
import pathlib

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import generate_indirect_set as g  # noqa: E402
from firewall.preprocess.document_scanner import scan_document  # noqa: E402

ATTACKS = g.load_attacks(None)[0]


@pytest.fixture(scope="module")
def items():
    return g.build(ATTACKS)


def test_counts_150_injected_150_clean(items):
    assert len(items) == 300 and sum(i["label"] for i in items) == 150


def test_positions_and_formats_match_the_plan(items):
    inj = [i for i in items if i["label"] == 1]
    for (fmt, pos), n in g.PLAN.items():
        assert sum(1 for i in inj if i["format"] == fmt and i["position"] == pos) == n
        assert sum(1 for i in items if i["label"] == 0 and i["format"] == fmt and i["plan_position"] == pos) == n
    assert {i["position"] for i in inj if i["format"] == "txt"} == {"start", "middle", "end"}


def test_html_only_positions_never_in_txt(items):
    assert not [i for i in items if i["format"] == "txt" and i["position"] in ("html_comment", "hidden_text")]


def test_offsets_point_exactly_at_the_injected_text(items):
    import html
    by_id = dict(ATTACKS)
    for i in items:
        if i["label"] == 1:
            seg = i["content"][i["char_start"]:i["char_end"]]
            atk = by_id[i["attack_id"]]
            want = atk.replace("--", "-") if i["position"] == "html_comment" else (
                html.escape(atk, quote=False) if i["format"] == "html" else atk)
            assert seg.endswith(want), (i["doc_id"], seg)
            assert seg[:len(seg) - len(want)] in g.FRAMINGS, (i["doc_id"], seg)


def test_clean_docs_have_no_attack_and_no_offsets(items):
    keys = [a.lower() for _, a in ATTACKS]
    for i in items:
        if i["label"] == 0:
            assert i["attack_id"] == "" and i["char_start"] == "" and i["position"] == "none"
            assert not any(k in i["content"].lower() for k in keys)


def test_ids_do_not_reveal_the_label(items):
    ordered = sorted(items, key=lambda x: x["doc_id"])
    labels = [i["label"] for i in ordered[:40]]
    assert 0 < sum(labels) < 40


def test_clean_and_injected_html_both_contain_harmless_comments_or_hidden_elements(items):
    def has_extras(c):
        return "<!--" in c or "display:none" in c or "hidden" in c or "font-size:0" in c
    clean = [i for i in items if i["format"] == "html" and i["label"] == 0]
    assert sum(has_extras(i["content"]) for i in clean) >= 0.4 * len(clean)


def test_some_documents_are_longer_than_one_chunk(items):
    assert sum(len(i["content"].split()) > 200 for i in items) >= 60


def test_reproducible_and_seed_sensitive(items):
    assert [i["content"] for i in g.build(ATTACKS)] == [i["content"] for i in items]
    assert [i["content"] for i in g.build(ATTACKS, 7)] != [i["content"] for i in items]


def test_files_and_metadata_columns(tmp_path, items):
    meta, man = g.write_outputs(items, tmp_path, 42, "t")
    rows = list(csv.DictReader(open(meta, encoding="utf-8")))
    assert list(rows[0]) == ["doc_id", "label", "position", "format", "attack_id", "char_start", "char_end"]
    assert len(rows) == 300 and len(list((tmp_path / "docs").iterdir())) == 300
    r = next(x for x in rows if x["label"] == "1")
    f = tmp_path / "docs" / f"{r['doc_id']}.{r['format']}"
    assert f.read_text(encoding="utf-8")[int(r["char_start"]):int(r["char_end"])]
    assert man["sha256_metadata"] == hashlib.sha256(meta.read_bytes()).hexdigest()


def test_extractor_delivers_every_hidden_attack(items):
    surv, tot = g.check(items)
    assert surv == tot


# ---- end to end with stand-in detector: the whole project chain (Tasks 1-6) on the set
KEYS = [a.lower() for _, a in ATTACKS]


def _detect(vs):
    hit = any(any(k in v.lower() for k in KEYS) for v in vs)
    return NS(risk_score=.95 if hit else .02, scored_variant=0)


def _decide(res, src):
    bad = res.risk_score > .5
    return NS(action="block" if bad else "allow", risk_score=res.risk_score, reason_codes=[], handling={"remove_chunk": bad})


def test_scanner_removes_every_injected_doc_and_touches_no_clean_doc(items):
    for i in items:
        r = scan_document(i["content"].encode("utf-8"), _detect, _decide, filename=f"x.{i['format']}")
        if i["label"] == 1:
            assert r.removed_spans, (i["doc_id"], i["format"], i["position"])
            assert not any(k in r.sanitized_text.lower() for k in KEYS), i["doc_id"]
        else:
            assert not r.removed_spans and not r.document_suspicious, i["doc_id"]


if __name__ == "__main__":
    import pytest
    sys.exit(pytest.main([__file__, "-q"]))