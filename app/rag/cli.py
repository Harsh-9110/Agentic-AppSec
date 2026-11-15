"""Prepare/index trusted notes before serving PR scans; never fetch remote content."""

import argparse
import json
from pathlib import Path

from app.rag.corpus import EMBEDDINGS_PATH, write_prepared_artifacts
from app.rag.index import ChromaKnowledgeIndex
from app.rag.models import KnowledgeError


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    prepare = commands.add_parser("prepare", help="rebuild bundled hash embeddings and manifest")
    prepare.add_argument("--output", type=Path, default=EMBEDDINGS_PATH)
    index = commands.add_parser("index", help="populate or validate the versioned Chroma collection")
    index.add_argument("--path", type=Path, required=True)
    index.add_argument("--rebuild", action="store_true", help="replace the current version after a failed build")
    status = commands.add_parser("status", help="validate the existing index without adding records")
    status.add_argument("--path", type=Path, required=True)
    query = commands.add_parser("query", help="retrieve trusted notes from the existing index")
    query.add_argument("--path", type=Path, required=True)
    query.add_argument("--text", required=True)
    query.add_argument("--cwe", action="append", default=[])
    query.add_argument("--limit", type=int, default=4)
    arguments = parser.parse_args()
    try:
        if arguments.command == "prepare":
            result = write_prepared_artifacts(output=arguments.output)
        else:
            knowledge = ChromaKnowledgeIndex(arguments.path)
            if arguments.command == "index":
                result = knowledge.build(rebuild=arguments.rebuild).model_dump(mode="json")
            elif arguments.command == "status":
                result = knowledge.status().model_dump(mode="json")
            else:
                result = {"documents": [document.model_dump(mode="json") for document in knowledge.retrieve(
                    arguments.text, cwes=arguments.cwe, limit=arguments.limit,
                )]}
        print(json.dumps(result, indent=2))
        return 0
    except KnowledgeError as error:
        print(json.dumps({"status": "error", "code": error.code}))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
