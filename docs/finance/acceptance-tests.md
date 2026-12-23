# Acceptance scenarios

Amounts below are synthetic dollars. Convert exactly to integer milliunits in fixtures. Start each row independently unless noted.

## Milestone 1

Use May 1 through May 15 exclusive, as of May 10, with confirmed pay 3000, protected bills 1200, giving 300, savings 200, reserve contribution 100, essential estimates 600 and no spending. All inputs are current. Expected remainder 600 and five days left.

| Case | Change | Expected |
| --- | --- | --- |
| A1 | Add a 1200 repair with 850 opening vehicle reserve | Reserve ends at 0, uncovered 350, remainder 250 |
| A2 | Preview optional towels 100 after A1 | Preview 150, actual remains 250 |
| A3 | Pay 200 from protected bills | Remainder 600, bill hold falls by 200, no uncovered spend |
| A4 | Apply the new 100 contribution to a 125 repair with no opening reserve | Remainder 575 |
| A5 | Spend 75 on groceries from the forecast | Estimate 525, remainder 600. Increase estimate by 40 and get 560 |
| A6 | Move 50 between two optional allowances | Remainder 600 |
| A7 | Unmatched optional pending 80, then matched posted 80 | Both snapshots return 520 |
| A8 | Optional spending 650 | Shortfall 50, signed result -50 |
| A9 | Missing paycheck, stale input, ambiguous match, or as of May 15 without new pay, each separately | Review with specific reason and no headline |
| A10 | Spend exactly 600, then one additional milliunit | Valid zero, then shortfall of one milliunit |
| A11 | Invalid dates, duplicate funding identifiers, excess coverage, negative expense, float or boolean amount | Reject malformed input deterministically |

Check repeatability, immutable input, order invariance for explicitly attributed shares, and conservation of every funding source. A7 tests normalized snapshots. Database matching comes later.

## Integration and rollout

- Replaying an import, including split children, yields identical balances. Simulate interruption before checkpoint, upstream deletion, refund to a prior reserve, transfer pair and card payment. Verify no duplication or accidental income.
- A purchase pending across payday matches exactly once. Two equal purchases on the same day require review if ambiguous. A correction after close preserves the original statement and creates an auditable adjustment.
- Reconcile 250 surplus, split 150 and 100 across goals, retry the same confirmation, then start the next period. Expect one receipt, no extra spending capacity and intact unrelated reserves. Reject oversweep and conflicting concurrent edits.
- Run the [parity matrix](mcp-parity.md) with separate adult identities and an unauthorized subject. Repeat with the PWA stopped. Verify expired sessions, revoked access, stale revisions and an attempted action by a different actor fail without data disclosure or mutation.
- Restore a synthetic backup and verify ledger totals, source watermark, authorization, invalidation of pending confirmations and a safe refresh before showing current figures.
