from django.urls import path

from . import siteviews

urlpatterns = [
    path('', siteviews.page, name='ua-site-notify'),
    path('unsubscribe/', siteviews.public_unsubscribe, name='ua-site-notify-unsubscribe'),
]
for _name in ('overview', 'subscribe', 'save', 'test', 'unsubscribe'):
    urlpatterns.append(path('ajax/' + _name, getattr(siteviews, _name), name='ua-site-notify-' + _name))
