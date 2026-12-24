from django.conf import settings
from django.contrib.auth.decorators import login_not_required
from django.contrib.auth.views import LoginView, LogoutView
from django.contrib.staticfiles.views import serve
from django.urls import path

from . import views

urlpatterns = [
    path("login/", LoginView.as_view(template_name="hub/login.html", redirect_authenticated_user=True), name="login"),
    path("logout/", LogoutView.as_view(), name="logout"),
    path("", views.dashboard, name="dashboard"),
    path("reports/", views.reports, name="reports"),
    path("reports/<int:pk>/", views.report, name="report"),
    path("reports/<int:pk>/delete/", views.delete_report, name="delete-report"),
    path("reports/<int:pk>/export.<str:kind>", views.export, name="export"),
    path("issues/<int:pk>/", views.review, name="review"),
    path("issues/<int:pk>/screenshot.png", views.screenshot, name="screenshot"),
    path("account/", views.account, name="account"),
    path("account/tokens/", views.add_token, name="add-token"),
    path("account/tokens/<int:pk>/revoke/", views.revoke_token, name="revoke-token"),
    path("people/", views.people, name="people"),
    path("people/<int:pk>/", views.change_person, name="change-person"),
    path("people/<int:pk>/password/", views.set_password, name="set-password"),
]
if settings.TRIAL:  # on a real server the web server sends these files
    urlpatterns.append(path("static/<path:path>", login_not_required(serve), {"insecure": True}))
