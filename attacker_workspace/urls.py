from django.urls import path
from . import views
urlpatterns=[path("",views.workspace,name="attacker_dashboard"),
 path("<int:paper_id>/weak/",views.weak_attack,name="weak_attack"),
 path("<int:paper_id>/real/",views.real_attack,name="real_attack")]
