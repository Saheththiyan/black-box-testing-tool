import json
from pathlib import Path

from django.contrib.auth.models import User
from django.core.exceptions import ValidationError
from django.core.management.base import BaseCommand, CommandError

from hub.models import Report


class Command(BaseCommand):
    help = "Add a report that the desktop app exported as JSON."

    def add_arguments(self, parser):
        parser.add_argument("username")
        parser.add_argument("file", type=Path)
        parser.add_argument("--folder", nargs="*", default=[], help="Folder names from the top down: --folder Client 2026")

    def handle(self, username, file, folder, **options):
        try:
            report = Report.load(User.objects.get(username=username), json.loads(file.read_text("utf-8")), folder)
        except User.DoesNotExist:
            raise CommandError(f"There is no account called {username}.") from None
        except OSError as error:
            raise CommandError(f"Could not read {file}: {error.strerror}.") from None
        except (KeyError, TypeError, ValueError, AttributeError, ValidationError) as error:
            raise CommandError(f"{file} is not a KTScan JSON report: {error}") from None
        self.stdout.write(f"Saved report {report.pk} on {report.url}.")
