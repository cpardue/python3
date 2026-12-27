#!/usr/bin/env python3
"""
mx_recon.py - Email Security DNS Reconnaissance Tool (v2.0)

Checks MX, SPF, DMARC, and DKIM DNS records for a domain, identifies email
hosting providers, parses record details, and outputs security assessments.

Original concept by Chris Pardue (github.com/cpardue).
Rewritten and enhanced with:
  - Proper argparse CLI
  - Batch domain processing
  - Expanded provider database (35+ providers)
  - JSON/CSV output options
  - Better error handling and DNS parsing
  - Security posture summary

Usage:
    python mx_recon_v2.py example.com
    python mx_recon_v2.py example.com --format json --output report.json
    python mx_recon_v2.py --batch domains.txt
    python mx_recon_v2.py example.com another.com third.com
"""

import argparse
import csv
import io
import json
import logging
import os
import re
import sys
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

try:
    import dns.resolver
    import dns.exception
except ImportError:
    print("ERROR: dnspython is required. Install it with: pip install dnspython")
    sys.exit(1)

__version__ = "2.0.0"