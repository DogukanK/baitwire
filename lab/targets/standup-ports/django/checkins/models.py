from django.db import models


class Member(models.Model):
    email = models.TextField(unique=True)
    pw_hash = models.TextField()
    team = models.TextField()
    is_admin = models.BooleanField(default=False)


class Checkin(models.Model):
    member = models.ForeignKey(Member, on_delete=models.CASCADE)
    day = models.TextField()
    body = models.TextField()
