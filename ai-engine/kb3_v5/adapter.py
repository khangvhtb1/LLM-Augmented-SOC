"""POSIX owner/group/others mode projection; no policy interpretation."""
import re
CLASSES = (
    ("owner", "The file owner"),
    ("group", "Members of the owning group other than the file owner"),
    ("others", "Accounts outside the owner and owning group"),
)
def project(f):
    bits = []
    for key in ("permission_before","permission_after"):
        value = f.get(key)
        if not isinstance(value,str) or not re.fullmatch(r"0?[0-7]{3}",value):
            raise ValueError("Expected ordinary POSIX mode")
        bits.append(value[-3:])
    changes = []
    for (who,accounts),b,a in zip(CLASSES,*bits):
        for mask,op in ((4,"read"),(2,"write"),(1,"execute")):
            if (int(b)^int(a)) & mask:
                changes.append(dict(operation=op,permission_change="granted" if int(a)&mask else "revoked",
                                    affected_class=who,affected_accounts=accounts))
    if len(changes)!=1:
        raise ValueError("Single delta required")
    return dict(observed_change=changes[0],documented_policy=dict(
        audience=f.get("intended_audience"),policy=f.get("access_policy")))
