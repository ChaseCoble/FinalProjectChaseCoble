# INF601 - Advanced Programming in Python
# Chase Coble
# Final Project

from django.apps import AppConfig


class ThreatintelConfig(AppConfig):
    name = 'threatintel'

    def ready(self):
        # Importing services connects its post_save receiver that mints agent tokens
        from threatintel import services  # noqa: F401
