import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

# Keep main collectable while the planner module has not landed yet (W3): skip its tests then.
collect_ignore = []
if not os.path.exists(os.path.join(os.path.dirname(__file__), "..", "app", "planner.py")):
    collect_ignore.append("test_planner.py")
