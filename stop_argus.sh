#!/bin/bash
tmux kill-session -t argus 2>/dev/null
echo "Python services stopped. Docker containers and system services left running (use 'docker stop <name>' / systemctl if a full teardown is needed)."
