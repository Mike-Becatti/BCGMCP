import unittest

from home_mcp_server.integrations.tasks.marker_plan import (
    MarkerPlanError, MarkerSpec, plan_marker_labels, verify_created_marker,
)


class MarkerPlanTests(unittest.TestCase):
    board = {"id": "board12345678", "closed": False}
    specs = (MarkerSpec("visibility.private", "Home MCP / Visibility / Private", "visibility"),
             MarkerSpec("visibility.household", "Home MCP / Visibility / Household", "visibility"),
             MarkerSpec("assignment.person-alpha", "Home MCP / Assignment / PersonAlpha", "assignment"))

    def plan(self, labels=(), approved=None, board=None, specs=None):
        return plan_marker_labels("board12345678", board or self.board, labels,
            self.specs if specs is None else specs, approved_existing_ids=approved or {})

    def test_fresh_plan_only_proposes_exact_missing_markers(self):
        old = {"id": "oldlabel1234", "idBoard": "board12345678", "name": "Unrelated household label"}
        plan = self.plan([old])
        self.assertEqual(plan.creates, self.specs)
        self.assertEqual(plan.reuses, ())
        self.assertEqual(old["name"], "Unrelated household label")

    def test_rerun_reuses_only_exact_ids_from_validated_receipts(self):
        inventory, approved = [], {}
        for index, spec in enumerate(self.specs):
            value = {"id": f"label123456{index}", "idBoard": "board12345678", "name": spec.exact_name}
            receipt = verify_created_marker("board12345678", spec, value, dict(value))
            inventory.append(value)
            approved[receipt.key] = receipt.label_id
        plan = self.plan(inventory, approved)
        self.assertEqual(plan.creates, ())
        self.assertEqual({item.label_id for item in plan.reuses}, set(approved.values()))

    def test_existing_name_without_exact_id_approval_is_not_adopted(self):
        for name in (self.specs[0].exact_name, self.specs[0].exact_name.upper()):
            with self.subTest(name=name), self.assertRaisesRegex(MarkerPlanError, "unapproved_name_collision"):
                self.plan([{"id": "label1234567", "idBoard": "board12345678", "name": name}])

    def test_wrong_or_closed_board_denies(self):
        for board in ({"id": "otherboard01", "closed": False}, {"id": "board12345678", "closed": True}):
            with self.subTest(board=board), self.assertRaises(MarkerPlanError):
                self.plan(board=board)

    def test_foreign_board_label_or_duplicate_inventory_identity_denies(self):
        label = {"id": "label1234567", "idBoard": "board12345678", "name": "Other"}
        for inventory in ([{**label, "idBoard": "otherboard01"}], [label, label]):
            with self.subTest(inventory=inventory), self.assertRaises(MarkerPlanError):
                self.plan(inventory)

    def test_duplicate_marker_names_are_ambiguous_even_with_one_approved_id(self):
        value = {"id": "label1234567", "idBoard": "board12345678", "name": self.specs[0].exact_name}
        with self.assertRaisesRegex(MarkerPlanError, "duplicate_name_collision"):
            self.plan([value, {**value, "id": "label2345678"}], {self.specs[0].key: value["id"]})

    def test_approved_id_renamed_or_missing_denies(self):
        for inventory in ([], [{"id": "label1234567", "idBoard": "board12345678", "name": "Renamed"}]):
            with self.subTest(inventory=inventory), self.assertRaisesRegex(MarkerPlanError, "approved_identity_changed"):
                self.plan(inventory, {self.specs[0].key: "label1234567"})

    def test_duplicate_spec_keys_or_normalized_names_deny(self):
        for specs in ((self.specs[0], self.specs[0]), (self.specs[0], MarkerSpec("other", self.specs[0].exact_name.upper(), "visibility"))):
            with self.subTest(specs=specs), self.assertRaisesRegex(MarkerPlanError, "duplicate_spec"):
                self.plan(specs=specs)

    def test_invalid_create_evidence_is_ambiguous_and_never_a_receipt(self):
        valid = {"id": "label1234567", "idBoard": "board12345678", "name": self.specs[0].exact_name}
        for result, readback in (({}, valid), (valid, {}), (valid, {**valid, "idBoard": "otherboard01"}),
                                 (valid, {**valid, "name": "Other"}), (valid, {**valid, "id": "label2345678"})):
            with self.subTest(result=result, readback=readback), self.assertRaisesRegex(MarkerPlanError, "ambiguous_create_no_retry"):
                verify_created_marker("board12345678", self.specs[0], result, readback)

    def test_unknown_approved_marker_key_denies(self):
        with self.assertRaisesRegex(MarkerPlanError, "unknown_approved_key"):
            self.plan(approved={"unapproved.key": "label1234567"})


if __name__ == "__main__":
    unittest.main()
