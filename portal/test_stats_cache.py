"""Local deterministic tests. No external socket or database required."""
import copy
import importlib.util
from pathlib import Path
import json
import time
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('stats_cache',Path(__file__).with_name('stats_cache.py'))
cache = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cache)


class DB:
    stack = ()
    queries = 0

    def execute(self,sql,params):
        self.queries += 1
        self.today = params[-1]
        return self

    def fetchone(self):
        return 9,5,4,2,[[self.today,1,2,3]]


class SummaryTest(unittest.TestCase):
    def setUp(self):
        cache._retry = 0
        self.db = DB()
        self.value = cache.read_totals(self.db)
        self.db.queries = 0

    def test_roundtrip(self):
        with patch.object(cache,'command',return_value=None) as redis:
            self.assertEqual(self.value,self.read())
            args = redis.call_args.args
            self.assertEqual(args[0],b'SET')
            self.assertEqual(args[3:],(b'EX',b'5',b'NX'))
            redis.return_value = args[2]
            self.assertEqual(self.value,self.read())
            self.assertEqual(self.db.queries,1)
        self.assertEqual(len(self.value['days']),7)
        self.assertEqual(self.value['days'][0]['visits'],0)

    def read(self):
        return cache.summary(self.db,self.db.today,lambda _: self.fail('unexpected fallback'))

    def test_failure_and_cooldown(self):
        with patch.object(cache,'command',side_effect=TimeoutError) as redis:
            self.assertEqual(self.value,self.read())
            self.assertEqual(self.value,self.read())
            self.assertEqual(self.db.queries,2)
            redis.assert_called_once()

    def test_transaction(self):
        self.db.stack = [1]
        with patch.object(cache,'command') as redis:
            self.assertEqual('sql',cache.summary(self.db,self.db.today,lambda _: 'sql'))
            redis.assert_not_called()

    def test_corruption_staleness_and_excess_fields(self):
        bad = copy.deepcopy(self.value)
        bad['days'][0]['extra']='discard'
        self.assertFalse(cache.valid(bad,self.db.today))
        self.assertFalse(cache.valid(self.value,self.db.today+1))
        for raw in [b'?',json.dumps([time.time_ns(),bad]),json.dumps([0,self.value])]:
            self.db.queries = cache._retry = 0
            with patch.object(cache,'command',return_value=raw):
                self.assertEqual(self.value,self.read())
                self.assertEqual(self.db.queries,1)


if __name__=='__main__':
    unittest.main()
