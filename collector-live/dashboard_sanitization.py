"""Approved dashboard-only adapter. Never restores logs absent from pinned data."""
import copy,importlib.util,pathlib
HERE=pathlib.Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('approved_display_sanitizer',HERE/'sanitization-review-20261208/dashboard_sanitizer_proposal.py')
sanitizer=importlib.util.module_from_spec(spec);spec.loader.exec_module(sanitizer)

def sanitize_view(document,*,collected=False,source_reference=None):
    result=copy.deepcopy(document)
    if not collected:
        if result.get('full_log')is not None or result.get('full_log_safe')is not None:
            raise RuntimeError('UNAPPROVED_LOG_RESTORATION')
        # Missing source is unknown, not False/0. Preserve the approved payload.
        return result
    if source_reference is None:raise RuntimeError('VERIFIED_SOURCE_REFERENCE_REQUIRED')
    safe=sanitizer.sanitize(result.get('full_log'),source_reference)
    result['full_log']=None
    for key,value in safe.items():
        if key in result:result[key]=value
    return result
