from fastapi import APIRouter

router = APIRouter(prefix="/items", tags=["items"])


@router.get("/")
def list_items():
    return []


@router.get("/{item_id:int}")
def read_item(item_id: int):
    return {"id": item_id}


@router.api_route("/{item_id}/archive", methods=["POST", "PUT"])
def archive(item_id: int):
    return {"id": item_id, "archived": True}
