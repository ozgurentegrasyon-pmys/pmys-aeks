from django.shortcuts import render


def bilgi_info_view(request):
    return render(request, "authentication/bilgi_info.html")
