_last_note = None

def set_last_system_note(msg: str):
    global _last_note
    _last_note = msg

def get_last_system_note():
    global _last_note
    note = _last_note
    _last_note = None
    return note

add_system_note = set_last_system_note
