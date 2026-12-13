import unittest

from engine.xray_batch_utils import retain_valid_xray_groups


class XrayBatchSalvageTests(unittest.TestCase):
    def test_one_bad_node_only_triggers_individual_checks_in_its_group(self):
        items = [(port, {"raw": f"node-{port}"}) for port in range(40)]
        calls = []

        def validator(group):
            calls.append([port for port, _ in group])
            return all(cfg["raw"] != "node-3" for _, cfg in group)

        retained = retain_valid_xray_groups(items, validator, group_size=8)

        self.assertEqual(retained, [item for item in items if item[0] != 3])
        # Five group checks plus eight individual checks for the one bad group.
        self.assertEqual(len(calls), 13)
        self.assertTrue(all(len(group) == 1 for group in calls[1:9]))
        self.assertEqual([len(group) for group in calls[9:]], [8, 8, 8, 8])

    def test_all_valid_groups_are_kept_without_individual_rechecks(self):
        items = [(port, {"raw": f"node-{port}"}) for port in range(19)]
        calls = []

        def validator(group):
            calls.append(len(group))
            return True

        retained = retain_valid_xray_groups(items, validator, group_size=8)

        self.assertEqual(retained, items)
        self.assertEqual(calls, [8, 8, 3])

    def test_empty_input_is_safe(self):
        calls = []
        self.assertEqual(retain_valid_xray_groups([], lambda group: calls.append(group)), [])
        self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main()
