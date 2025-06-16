from django.contrib.auth.decorators import login_required
from django.http import HttpResponse


# django project landing page
@login_required
def landing(request):
    return HttpResponse("This is the landing page for the sample_project")
