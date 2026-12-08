"""Pure-function checks for the per-body DMM table matrix; no firmware input."""
import json
import tempfile
import unittest
from pathlib import Path

from tools.research.dmm_bodies import (SpecError, chain_rule_intersection,
                                       decode_rule_matrix, describe_parent_links,
                                       index_tables, load_body_specs,
                                       resolve_extent_chain)


def header(extent_id, parent, children=(), rules=None, offset=None):
    """One parsed header row in the shape DmmConfigProbe.tables() returns."""
    row = {'header': [0, 0, parent, extent_id],
           'children': [list(child) for child in children]}
    if rules is not None:
        row['rules'] = list(rules)
    if offset is not None:
        row['header_file_offset'] = offset
    return row


def tables(root, *extents):
    return {'root_extents': [root], 'extents': list(extents), 'units': []}


def rules_at(*active):
    flags = [0] * 64
    for rule in active:
        flags[rule] = 1
    return flags


class RuleMatrixTests(unittest.TestCase):
    def test_rules_are_read_from_header_plus_0x10(self):
        config = bytearray(0x80)
        config[0x10:0x20] = bytes([0, 1, 2, 4] + [0] * 6)
        result = decode_rule_matrix(bytes(config), [header(0, 0, offset=0)])
        self.assertEqual(result['value_set'], [0, 1, 2, 4])
        self.assertEqual(result['active_counts'][:6], [0, 1, 1, 1, 0, 0])
        self.assertEqual(result['rule0_histogram'], {'0x00': 1})
        self.assertEqual(result['headers'][0]['rules_hex'][:8], '00010204')

    def test_header_without_offset_or_outside_config_is_refused(self):
        with self.assertRaises(ValueError):
            decode_rule_matrix(b'\x00' * 0x50, [header(1, 0)])
        with self.assertRaises(ValueError):
            decode_rule_matrix(b'\x00' * 0x50, [header(1, 0, offset=0x10)])


class ParentLinkTests(unittest.TestCase):
    def test_header_leaf_and_unresolved_links_are_counted_separately(self):
        root = header(0, 0, children=[(0, 0, 5, 0x1000, 0)])
        one = header(1, 0)
        two = header(2, 0, children=[(0, 0, 5, 0x1000, 0)])
        three = header(3, 5, children=[(0, 0, 2, 0x1000, 0)])
        four = header(4, 2)
        missing = header(6, 0x33)
        index = index_tables(tables(root, one, two, three, four, missing))
        links = describe_parent_links(None, index)
        self.assertEqual(links['root_ids'], [0])
        self.assertEqual(links['roots'], 1)
        self.assertEqual(links['non_root_headers'], 5)
        self.assertEqual(links['header_parent_links'], 3)
        self.assertEqual(links['leaf_parent_links'], 1)
        self.assertEqual(links['header_parents_also_leaf_ids'], 1)
        self.assertEqual(links['unresolved_parent_links'],
                         [{'id': 6, 'parent': 0x33}])


class ChainTests(unittest.TestCase):
    def compare(self, result, expected_chains, cycles=0):
        self.assertEqual(result['cycles'], cycles)
        self.assertEqual(
            [[(entry['id'], entry['role'], entry.get('owner'))
              for entry in chain['path']] for chain in result['chains']],
            expected_chains)

    def test_self_root_is_the_terminal(self):
        index = index_tables(tables(header(0, 0)))
        self.compare(resolve_extent_chain(0, index), [[(0, 'root', None)]])

    def test_header_chain_climbs_word_two(self):
        index = index_tables(tables(header(0, 0), header(1, 0), header(2, 1)))
        self.compare(resolve_extent_chain(2, index),
                     [[(2, 'header', None), (1, 'header', None), (0, 'root', None)]])

    def test_leaf_parent_is_one_branch_per_distinct_owner(self):
        index = index_tables(tables(
            header(0, 0),
            header(1, 0),
            header(2, 1, children=[(0, 0, 5, 0x1000, 0),
                                   (0, 0, 5, 0x1000, 0)])))
        self.compare(resolve_extent_chain(5, index),
                     [[(5, 'leaf', 2), (1, 'header', None), (0, 'root', None)]])

    def test_an_id_naming_header_and_leaf_keeps_the_header_reading(self):
        index = index_tables(tables(
            header(0, 0),
            header(1, 0),
            header(2, 1),
            header(3, 2),
            header(4, 1, children=[(0, 0, 2, 0x1000, 0)])))
        result = resolve_extent_chain(3, index)
        self.compare(result, [[(3, 'header', None), (2, 'header', None),
                               (1, 'header', None), (0, 'root', None)]])

    def test_a_parent_cycle_is_counted_and_yields_no_chain(self):
        index = index_tables(tables(header(0, 0), header(1, 2), header(2, 1)))
        self.compare(resolve_extent_chain(1, index), [], cycles=1)

    def test_missing_extent_is_reported_not_invented(self):
        index = index_tables(tables(header(0, 0)))
        result = resolve_extent_chain(0x99, index)
        self.assertEqual(result['chains'], [])
        self.assertEqual(result['unresolved'], [{'id': 0x99, 'path': []}])


class RuleIntersectionTests(unittest.TestCase):
    def test_root_rules_do_not_gate_and_headers_intersect(self):
        root = header(0, 0, rules=rules_at(0))
        one = header(1, 0, rules=rules_at(0, 1, 2))
        two = header(2, 1, rules=rules_at(1, 2, 3))
        index = index_tables(tables(root, one, two))
        chain = resolve_extent_chain(2, index)['chains'][0]
        self.assertEqual(chain_rule_intersection(chain, index), [1, 2])

    def test_leaf_owner_rules_are_applied(self):
        root = header(0, 0, rules=rules_at(0))
        one = header(1, 0, rules=rules_at(0, 1, 2))
        owner = header(2, 1, children=[(0, 0, 5, 0x1000, 0)],
                       rules=rules_at(1, 2, 3))
        index = index_tables(tables(root, one, owner))
        chain = resolve_extent_chain(5, index)['chains'][0]
        self.assertEqual(chain_rule_intersection(chain, index), [1, 2])


class BodySpecTests(unittest.TestCase):
    def write(self, document):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name) / 'bodies.json'
        path.write_text(json.dumps(document), encoding='utf-8')
        return path

    def row(self, name='body'):
        return {'name': name, 'module': 'm.ko', 'module_sha256': '0' * 64,
                'config': 'c.bin', 'config_sha256': '1' * 64}

    def test_valid_list_is_returned_verbatim(self):
        row = self.row()
        self.assertEqual(load_body_specs(self.write({'bodies': [row]})), [row])

    def test_duplicate_names_and_unexpected_keys_are_refused(self):
        with self.assertRaises(SpecError):
            load_body_specs(self.write({'bodies': [self.row(), self.row()]}))
        bad = self.row()
        bad['extra'] = True
        with self.assertRaises(SpecError):
            load_body_specs(self.write({'bodies': [bad]}))


if __name__ == '__main__':
    unittest.main()
