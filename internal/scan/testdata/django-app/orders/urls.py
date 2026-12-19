from django.urls import include, path, re_path
from rest_framework.routers import DefaultRouter

from . import views

router = DefaultRouter()
router.register(r"orders", views.OrderViewSet, basename="order")

urlpatterns = [
    path("", include(router.urls)),
    path("orders/<int:pk>/refund/", views.refund),
    path("health/", views.health),
    re_path(r"^legacy/orders/(?P<pk>\d+)/$", views.refund),
]
