import errno, ssl, unittest, urllib.error
from startup_control import ready, transient, construct

class Tests(unittest.TestCase):
    def test_reset_then_ready(self):
        rows=[]; failures=[ConnectionResetError(), ConnectionRefusedError(), TimeoutError()]
        def factory():
            if failures: raise failures.pop(0)
            return 'ready'
        self.assertEqual(ready(factory, lambda *x: rows.append(x), lambda s:None,lambda:False),'ready')
        self.assertEqual([r[1] for r in rows],[2,4,8])
    def test_safety_not_retried(self):
        for e in [AssertionError('guard'),ValueError('checkpoint'),ssl.SSLCertVerificationError(),OSError(errno.EAGAIN,'resource'),RuntimeError('other')]:
            self.assertFalse(transient(e))
    def test_http(self):
        for code in [401,403,400]: self.assertFalse(transient(urllib.error.HTTPError('',code,'',{},None)))
        self.assertTrue(transient(urllib.error.HTTPError('',503,'',{},None)))
    def test_wrapped_tls_not_retried(self):
        self.assertFalse(transient(urllib.error.URLError(ssl.SSLCertVerificationError())))
        self.assertTrue(transient(urllib.error.URLError(ConnectionRefusedError())))
    def test_backoff_capped_and_stop(self):
        delays=[]
        def fail(): raise ConnectionResetError()
        self.assertIsNone(ready(fail, lambda *x:None, delays.append,lambda:len(delays)==12))
        self.assertEqual(max(delays),30)
    def test_partial_constructor_closes_resources(self):
        closed=[]
        class Resource:
            def close(self):closed.append(True)
        class Broken:
            def __init__(self):
                self.session=Resource();self.lock=Resource();raise ConnectionResetError()
        with self.assertRaises(ConnectionResetError):construct(Broken)
        self.assertEqual(len(closed),2)
    def test_safety_exception_propagates(self):
        def fail():raise AssertionError('guard')
        with self.assertRaises(AssertionError):ready(fail,lambda*x:self.fail(),lambda s:self.fail(),lambda:False)

if __name__=='__main__':unittest.main()
