from django.urls import path
from . import views
urlpatterns = [
 path("register/",views.register_view,name="register"),
 path("login/",views.login_view,name="login"),
 path("logout/",views.logout_view,name="logout"),
 path("teacher/",views.teacher_dashboard,name="teacher_dashboard"),
 path("controller/",views.controller_dashboard,name="controller_dashboard"),
 path("attacker/",views.attacker_dashboard,name="attacker_dashboard"),
]
