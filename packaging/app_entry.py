"""PyInstaller 진입점 (packaging/aosp1day-app.spec). 인자가 없으면 앱, 있으면 aosp1day CLI."""
import multiprocessing
import sys

from aosp1day.app.main import main

if __name__ == "__main__":
    multiprocessing.freeze_support()
    sys.exit(main())
