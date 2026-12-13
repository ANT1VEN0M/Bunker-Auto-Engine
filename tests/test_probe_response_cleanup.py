import unittest

from engine.probe_utils import is_http_204


class FakeResponse:
    def __init__(self, status):
        self.status = status
        self.closed = False

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.closed = True
        return False


class FakeOpener:
    def __init__(self, response):
        self.response = response
        self.call = None

    def open(self, request, timeout):
        self.call = (request, timeout)
        return self.response


class HttpProbeCleanupTests(unittest.TestCase):
    def test_204_response_is_closed(self):
        response = FakeResponse(204)
        opener = FakeOpener(response)
        request = object()

        self.assertTrue(is_http_204(opener, request, timeout=1.8))
        self.assertTrue(response.closed)
        self.assertEqual(opener.call, (request, 1.8))

    def test_non_204_response_is_also_closed(self):
        response = FakeResponse(200)
        opener = FakeOpener(response)

        self.assertFalse(is_http_204(opener, object(), timeout=1.8))
        self.assertTrue(response.closed)

    def test_exception_propagates_from_opener(self):
        class BrokenOpener:
            def open(self, request, timeout):
                raise TimeoutError("probe timeout")

        with self.assertRaises(TimeoutError):
            is_http_204(BrokenOpener(), object(), timeout=1.8)


if __name__ == "__main__":
    unittest.main()
