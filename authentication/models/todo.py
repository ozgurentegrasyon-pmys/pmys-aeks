from django.db import models


class Todo(models.Model):
    content = models.TextField()
    is_completed = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["is_completed", "-created_at"]
        verbose_name = "Yapılacak İş"
        verbose_name_plural = "Yapılacaklar Listesi"

    def __str__(self):
        return self.content[:50]
