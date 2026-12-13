from datetime import date, datetime, timezone
import unittest
from uuid import UUID

from home_mcp_server.integrations.calendar.deduplication import CorrelationCandidate, duplicate_groups
from home_mcp_server.integrations.calendar.models import CalendarError, EventIdentity


def candidate(source, event, *, uid="synthetic-uid", original=None, organizer="synthetic-organizer"):
    return CorrelationCandidate(EventIdentity(UUID(int=source), event, uid,
                                "series" if original is not None else None, original), organizer)


class DeduplicationTests(unittest.TestCase):
    def test_uid_organizer_and_original_occurrence_group_without_source_merging(self):
        original = datetime(2026, 12, 12, 14, tzinfo=timezone.utc)
        first, second = candidate(1, "a", original=original), candidate(2, "b", original=original)
        result = duplicate_groups((first, second))
        self.assertEqual(set(result[0].event_ids), {first.identity.event_id, second.identity.event_id})
        self.assertEqual(duplicate_groups((second, first)), result)

    def test_different_originals_organizers_or_missing_uids_never_group(self):
        baseline = candidate(1, "a", original=date(2026, 12, 12))
        for other in (candidate(2, "b", original=date(2026, 12, 13)),
                      candidate(2, "b", original=date(2026, 12, 12), organizer="different"),
                      candidate(2, "b", original=date(2026, 12, 12), uid=None)):
            self.assertEqual(duplicate_groups((baseline, other)), ())

    def test_same_source_ambiguity_blocks_whole_group(self):
        self.assertEqual(duplicate_groups((candidate(1, "a"), candidate(1, "b"), candidate(2, "c"))), ())

    def test_repeated_resource_is_not_a_duplicate_copy(self):
        value = candidate(1, "a")
        with self.assertRaises(CalendarError):
            duplicate_groups((value, value))

    def test_candidate_budget_is_bounded(self):
        with self.assertRaisesRegex(CalendarError, "budget_exhausted"):
            duplicate_groups(candidate(1, str(n), uid=None) for n in range(2001))


if __name__ == "__main__":
    unittest.main()
