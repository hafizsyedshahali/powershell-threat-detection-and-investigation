"""Errors that stop a run. Problems with single records are collected as issues instead."""


class InvestigationError(Exception):
    """Unusable input, configuration or output location (exit code 2)."""
