"""
ASGI config for aeroshield_config project.

It exposes the ASGI callable as a module-level variable named ``application``.

For more information on this file, see
https://docs.djangoproject.com/en/6.1/howto/deployment/asgi/
"""

import os
import sys
from pathlib import Path

from django.core.asgi import get_asgi_application

base = Path(__file__).resolve().parent.parent
src = base / 'src'
if str(src) not in sys.path:
    sys.path.insert(0, str(src))

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'aeroshield_config.settings')

application = get_asgi_application()
