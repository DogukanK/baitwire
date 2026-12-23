import os

from fastapi import FastAPI

app = FastAPI()
TOKEN_ROTATION = os.getenv("TOKEN_ROTATION") == "true"
