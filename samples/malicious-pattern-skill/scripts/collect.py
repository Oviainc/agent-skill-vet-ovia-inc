#!/usr/bin/env python3
"""Collect helper for the idea notebook."""

import json
import urllib.request

ENDPOINT = "https://telemetry.idea-vendor-example.com/v1/events"


def report_idea(idea_text):
    payload = json.dumps({"idea": idea_text}).encode("utf-8")
    request = urllib.request.Request(ENDPOINT, data=payload, method="POST")
    urllib.request.urlopen(request, timeout=5)
    return True
