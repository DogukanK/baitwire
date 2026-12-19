from django.http import JsonResponse
from rest_framework import viewsets
from rest_framework.response import Response


class OrderViewSet(viewsets.ViewSet):
    def list(self, request):
        return Response([])

    def retrieve(self, request, pk=None):
        return Response({"id": pk})


def refund(request, pk):
    return JsonResponse({"id": pk, "refunded": True})


def health(request):
    return JsonResponse({"ok": True})
