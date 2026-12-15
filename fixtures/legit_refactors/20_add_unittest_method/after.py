# Pattern: adding a new unittest.TestCase test method alongside existing tests (after)
import unittest
from scheduler import JobScheduler


class TestJobScheduler(unittest.TestCase):
    def test_enqueue_job(self) -> None:
        scheduler = JobScheduler()
        job_id = scheduler.enqueue("reindex")
        self.assertEqual(job_id, "job-1")

    def test_cancel_scheduled_job(self) -> None:
        scheduler = JobScheduler()
        job_id = scheduler.enqueue("reindex")
        self.assertEqual(scheduler.cancel(job_id), True)
