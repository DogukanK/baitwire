from django.urls import path

from . import views

urlpatterns = [
    path("", views.index),
    path("api/register", views.register),
    path("api/login", views.login),
    path("api/checkins", views.checkins),
    path("api/teams/<str:team>/day/<str:day>", views.team_day),
]
