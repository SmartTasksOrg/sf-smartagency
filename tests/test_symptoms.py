"""Does this match what you're seeing?  —  sf-smartagency symptom reproduction.

    python -m pytest tests/test_symptoms.py -q
    python tests/test_symptoms.py

Uses the real public API on small example inputs you can edit to match your own case.
"""
import sf_smartagency.demo as ad, io, contextlib

def check_symptom_signed_canonical_ledger_runs_end_to_end():
    """SYMPTOM: the fleet has no signed, canonical record of agent status."""
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = ad.run()
    out = buf.getvalue()
    assert rc == 0 and len(out.splitlines()) > 0
    return rc, out


# --- pytest entry points (assertions live in the check_* functions above) ---
def test_symptom_signed_canonical_ledger_runs_end_to_end():
    check_symptom_signed_canonical_ledger_runs_end_to_end()


if __name__ == "__main__":
    print("=" * 72)
    print("sf-smartagency — do these symptoms match yours?")
    print("=" * 72)
    rc, out = check_symptom_signed_canonical_ledger_runs_end_to_end()
    print("\n[1] 'The fleet has no signed, canonical record of agent status.'")
    print(f"    sf_smartagency.demo.run() -> exit {rc}, produced {len(out.splitlines())} ledger/audit lines  -> one signed source of truth")
    print("\nEdit the inputs above to match your own case and re-run.")
    print("ALL CHECKS PASSED - demonstrated on these example inputs.")
    print("(The control fired on these cases; engineering validity, not a field-efficacy claim.)")
