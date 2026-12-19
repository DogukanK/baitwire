from fastapi import APIRouter

router = APIRouter(prefix="/files")


@router.get("/{file_path:path}")
def read_file(file_path: str):
    return {"path": file_path}
