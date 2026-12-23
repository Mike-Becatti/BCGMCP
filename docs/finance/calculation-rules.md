# Paycheck arithmetic

## Inputs and outputs

Use signed integer milliunits (1 dollar = 1000), a single currency per ledger, and explicit local dates. Reject floats and booleans as monetary input. Normalize provider signs once. Model periods as [payday, next payday) in America/New_York. Pass the as-of date explicitly. Persist a stable period assignment for same-day exceptions and pending purchases that post later.

Return status, signed remainder when reliable, named breakdown lines, reason codes and days remaining. A negative remainder is a shortfall. Missing payroll, ambiguous duplicates, an expired period awaiting payday, stale or incomplete inputs, or unresolved material expenses give a review state with reasons and no spendable headline. A known zero is a valid result.

## Single-count rule

For a confirmed period compute:

    remainder = confirmed net pay + approved signed adjustments
              - protected allocations retained or already applied
              - uncovered spending (posted plus unmatched pending)
              - remaining essential estimates outside protected allocations

Use disjoint amounts. Each expense is partitioned into prior reserve coverage, current protected coverage and uncovered spending. Check that shares sum to the expense and never overdraw a funding source. Retain current protected charges in the allocation line after payment. Remove released allocations only by explicit revision. Prior reserves never enter income. A new contribution is charged once even if used immediately.

- A bill allocated 200 costs 200 before and after it clears. A 230 payment adds 30 uncovered unless funded elsewhere. A lower payment leaves a hold until reviewed.
- With 300 expected groceries, a 75 purchase consumes 75 of spending and leaves 225 expected. The headline stays unchanged. If 300 is still needed, explicitly revise the remaining estimate back to 300. An optional bucket limit alone imposes no additional deduction.
- Split monthly funding and due-date funding are alternatives per obligation. Track the opening reserve and the amount due before payday. Expose a funding gap if installments will be insufficient. Never charge both the full bill and its contributions.
- Use split children instead of the parent. Exclude internal transfers and card settlements for already counted purchases. Track planned old-debt principal separately. Count interest once. Treat cash withdrawal as a transfer when cash spending is tracked. Associate refunds with the original funding shares, restoring reserves before releasing discretionary money as appropriate. Route unmatched credits to review.
- Replace a pending entry atomically on a confirmed match. If matching is ambiguous, preserve both records for review and suppress the headline. Reflect deletions and corrections by recomputing from canonical facts.
- A hypothetical purchase uses a copy of the same calculation. A bucket transfer conserves total allowance. A revised essential estimate may independently change the remainder.

## Close invariant

Allocate only confirmed positive remainder after reconciliation. Goal splits must sum to the approved sweep and cannot exceed the surplus. Carry forward protected amounts independently of the sweep. Resolve deficits explicitly. New payroll cannot erase a deficit silently. Repeating the same confirmed close must yield the original receipt.
