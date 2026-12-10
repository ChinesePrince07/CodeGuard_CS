from django.contrib.auth.decorators import login_required
from django.http import JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils.safestring import mark_safe
from django.views.decorators.csrf import csrf_exempt

from .forms import ComentarioForm
from .models import Post


@login_required
def buscar(request):
    termo = request.GET.get("q", "")
    posts = Post.objects.raw("SELECT * FROM blog_post WHERE titulo LIKE '%%%s%%'" % termo)
    return render(request, "blog/busca.html", {"posts": posts})


@csrf_exempt
@login_required
def comentar(request, slug):
    post = get_object_or_404(Post, slug=slug)
    form = ComentarioForm(request.POST)
    if not form.is_valid():
        return JsonResponse(form.errors, status=400)
    comentario = form.save(commit=False)
    comentario.post = post
    comentario.autor = request.user
    comentario.save()
    return redirect(post)


def detalhe(request, slug):
    post = get_object_or_404(Post, slug=slug, publicado=True)
    corpo = mark_safe(post.corpo)
    return render(request, "blog/detalhe.html", {"post": post, "corpo": corpo})
