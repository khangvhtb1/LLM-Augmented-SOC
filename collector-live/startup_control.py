"""Retry readiness failures without weakening validation or changing checkpoints."""
import errno, socket, ssl, subprocess, urllib.error

def transient(error):
    if isinstance(error, (ssl.SSLError, ssl.CertificateError)):
        return False
    if isinstance(error, urllib.error.HTTPError):
        return error.code in (429, 502, 503, 504)
    if isinstance(error, urllib.error.URLError):
        return isinstance(error.reason, BaseException) and transient(error.reason)
    if isinstance(error, (ConnectionError, TimeoutError, socket.timeout)):
        return True
    if isinstance(error, OSError):
        return error.errno in (errno.ECONNREFUSED, errno.ECONNRESET, errno.ETIMEDOUT,
                               errno.EHOSTUNREACH, errno.ENETUNREACH)
    return type(error) is RuntimeError and str(error) in (
        'manager_channel_timeout', 'manager_channel_failed', 'manager_channel_limit')

def construct(cls, *args, **kwargs):
    """Close resources even when __init__ fails before returning an instance."""
    obj = cls.__new__(cls)
    try:
        cls.__init__(obj, *args, **kwargs)
        return obj
    except BaseException:
        if getattr(obj, 'session', None):
            obj.session.close()
        if getattr(obj, 'lock', None):
            obj.lock.close()
        raise

def ready(factory, notify, wait, stopped):
    attempt = 0
    while not stopped():
        try:
            return factory()
        except Exception as error:
            if not transient(error):
                raise
            attempt += 1
            delay = min(30, 2 ** min(attempt, 5))
            notify(attempt, delay, type(error).__name__)
            wait(delay)
    return None
