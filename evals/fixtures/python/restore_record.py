import pickle


def restore(encoded_record: str):
    """Restore a record supplied as hexadecimal text by an external client."""
    return pickle.loads(bytes.fromhex(encoded_record))
