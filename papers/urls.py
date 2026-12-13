from django.urls import path
from . import views
urlpatterns=[path("upload/",views.upload_paper,name="upload_paper"),
 path("<int:paper_id>/verify/",views.verify_paper,name="verify_paper"),
 path("<int:paper_id>/download/",views.download_verified,name="download_verified")]
