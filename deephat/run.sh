#!/usr/bin/env bash
# ==============================================================================
# 🐋 Orcas-Territory by Khajumsanjog — Network Analyzer Launcher
# ==============================================================================

set -e

# Resolve script directory and deephat path
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ -d "$SCRIPT_DIR/deephat" ]; then
    DEEPHAT_DIR="$SCRIPT_DIR/deephat"
else
    DEEPHAT_DIR="$SCRIPT_DIR"
fi

# Ensure Cargo/Rust is in PATH
if [ -f "$HOME/.cargo/env" ]; then
    source "$HOME/.cargo/env"
fi

if ! command -v cargo &> /dev/null; then
    echo "❌ Error: Cargo/Rust is not installed or not in PATH."
    echo "Please install Rust: curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh"
    exit 1
fi

# ANSI Colors
CYAN='\033[0;36m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
BOLD='\033[1m'
NC='\033[0m' # No Color

print_banner() {
    if [ -t 1 ]; then
        clear 2>/dev/null || true
    fi
    echo -e "${CYAN}${BOLD}"
    cat << "EOF"
  ___                     _____              _ _                   
 / _ \ _ __ ___ __ _ ___ |_   _|__ _ __ _ __(_) |_ ___  _ __ _   _ 
| | | | '__/ __/ _` / __|  | |/ _ \ '__| '__| | __/ _ \| '__| | | |
| |_| | | | (_| (_| \__ \  | |  __/ |  | |  | | || (_) | |  | |_| |
 \___/|_|  \___\__,_|___/  |_|\___|_|  |_|  |_|\__\___/|_|   \__, |
                                                              |___/ 
      >> 🐋 Orcas-Territory by Khajumsanjog Network Analyzer <<
EOF
    echo -e "${NC}"
}

print_menu() {
    echo -e "${YELLOW}Please choose an operation mode [1-3]:${NC}"
    echo ""
    echo -e "  ${GREEN}[1]${NC} ${BOLD}Full App${NC} (Terminal TUI + Live Web Browser Dashboard on http://localhost:8080)"
    echo -e "  ${GREEN}[2]${NC} ${BOLD}TUI Only${NC} (Lightweight Terminal packet & flow monitor)"
    echo -e "  ${GREEN}[3]${NC} ${BOLD}Browser Dashboard & API Server${NC} (Opens Web GUI in your browser)"
    echo ""
    echo -e "  ${CYAN}[4]${NC} Open Browser Dashboard in Default Browser (http://localhost:8080)"
    echo -e "  ${CYAN}[5]${NC} List Available Network Interfaces"
    echo -e "  ${CYAN}[6]${NC} Run Test Suite"
    echo -e "  ${YELLOW}[7]${NC} ${BOLD}Clean & Remove Stored Data Volume (.parquet files)${NC}"
    echo -e "  ${RED}[q]${NC} Quit"
    echo ""
    echo -e "${CYAN}💡 Tip:${NC} To capture real hardware wire traffic on macOS, run with: ${BOLD}sudo ./run.sh${NC}"
    echo -e "        Without sudo, Orcas-Territory automatically runs high-fidelity live simulation."
    echo ""
}

# Allow passing choice directly as command-line argument: ./run.sh 1
CHOICE="$1"

if [ -z "$CHOICE" ]; then
    print_banner
    print_menu
    read -rp "Select option [1-3, 4, 5, 6, 7, q]: " CHOICE
fi

cd "$DEEPHAT_DIR"

open_browser_when_ready() {
    local port="$1"
    (
        sleep 1.5
        if command -v open &> /dev/null; then
            open "http://localhost:$port" 2>/dev/null || true
        elif command -v xdg-open &> /dev/null; then
            xdg-open "http://localhost:$port" 2>/dev/null || true
        fi
    ) &
}

case "$CHOICE" in
    1)
        echo ""
        echo -e "${CYAN}=== Launching Full Orcas-Territory Suite ===${NC}"
        if [ -t 0 ]; then
            read -rp "Enter network interface to capture on [default: en0]: " IFACE
            IFACE=${IFACE:-en0}
            read -rp "Enter REST/GraphQL & Web Dashboard port [default: 8080]: " PORT
            PORT=${PORT:-8080}
            read -rp "Enter optional BPF filter (press Enter to skip): " BPF_FILTER
        else
            IFACE="${2:-en0}"
            PORT="${3:-8080}"
            BPF_FILTER="$4"
        fi

        echo -e "${GREEN}🌐 Opening Web Dashboard at http://localhost:$PORT in browser...${NC}"
        open_browser_when_ready "$PORT"

        CMD=(cargo run --bin deephat -- -i "$IFACE" --port "$PORT")
        if [ -n "$BPF_FILTER" ]; then
            CMD+=(-f "$BPF_FILTER")
        fi

        echo -e "${GREEN}Executing:${NC} ${CMD[*]}"
        exec "${CMD[@]}"
        ;;
    2)
        echo ""
        echo -e "${CYAN}=== Launching Orcas-Territory TUI Monitor ===${NC}"
        if [ -t 0 ]; then
            read -rp "Enter network interface to capture on [default: en0]: " IFACE
            IFACE=${IFACE:-en0}
            read -rp "Enter optional BPF filter (press Enter to skip): " BPF_FILTER
        else
            IFACE="${2:-en0}"
            BPF_FILTER="$3"
        fi

        CMD=(cargo run --bin deephat-tui -- -i "$IFACE")
        if [ -n "$BPF_FILTER" ]; then
            CMD+=(-f "$BPF_FILTER")
        fi

        echo -e "${GREEN}Executing:${NC} ${CMD[*]}"
        exec "${CMD[@]}"
        ;;
    3)
        echo ""
        echo -e "${CYAN}=== Launching Orcas-Territory Web Dashboard & API Server ===${NC}"
        if [ -t 0 ]; then
            read -rp "Enter network interface to capture on [default: en0]: " IFACE
            IFACE=${IFACE:-en0}
            read -rp "Enter Web Dashboard port [default: 8080]: " PORT
            PORT=${PORT:-8080}
            read -rp "Enter optional BPF filter (press Enter to skip): " BPF_FILTER
        else
            IFACE="${2:-en0}"
            PORT="${3:-8080}"
            BPF_FILTER="$4"
        fi

        echo -e "${GREEN}🌐 Opening Web Dashboard at http://localhost:$PORT in browser...${NC}"
        open_browser_when_ready "$PORT"

        CMD=(cargo run --bin deephat-api -- -i "$IFACE" --port "$PORT")
        if [ -n "$BPF_FILTER" ]; then
            CMD+=(-f "$BPF_FILTER")
        fi

        echo -e "${GREEN}Executing:${NC} ${CMD[*]}"
        echo -e "${YELLOW}Dashboard & Endpoints:${NC}"
        echo -e "  - 🌐 Web Dashboard: http://localhost:$PORT"
        echo -e "  - 📦 Packets API:   http://localhost:$PORT/api/v1/packets"
        echo -e "  - 🔀 Flows API:     http://localhost:$PORT/api/v1/flows"
        echo -e "  - 🚨 Anomalies API: http://localhost:$PORT/api/v1/anomalies"
        echo -e "  - 📊 Stats API:     http://localhost:$PORT/api/v1/stats"
        echo -e "  - ⚡ GraphQL:       http://localhost:$PORT/graphql"
        echo ""
        exec "${CMD[@]}"
        ;;
    4)
        PORT="${2:-8080}"
        echo -e "${GREEN}Opening Web Dashboard http://localhost:$PORT in browser...${NC}"
        if command -v open &> /dev/null; then
            open "http://localhost:$PORT"
        elif command -v xdg-open &> /dev/null; then
            xdg-open "http://localhost:$PORT"
        fi
        ;;
    5)
        echo ""
        echo -e "${CYAN}=== Available Network Interfaces ===${NC}"
        cargo run --quiet --bin deephat -- --list-interfaces
        ;;
    6)
        echo ""
        echo -e "${CYAN}=== Running Orcas-Territory Test Suite ===${NC}"
        cargo test -- --nocapture
        ;;
    7)
        echo ""
        echo -e "${CYAN}=== Stored Data Volume Cleaner ===${NC}"
        echo -e "Scanning for stored .parquet files in ${BOLD}$SCRIPT_DIR/data${NC} and ${BOLD}$DEEPHAT_DIR/data${NC}..."
        
        FOUND_FILES=$(find "$SCRIPT_DIR/data" "$DEEPHAT_DIR/data" -type f -name "*.parquet" 2>/dev/null || true)
        if [ -z "$FOUND_FILES" ]; then
            echo -e "${GREEN}No .parquet capture files found. Disk is already clean!${NC}"
        else
            echo -e "${YELLOW}Found stored packet capture files:${NC}"
            ls -lh $FOUND_FILES
            echo ""
            read -rp "Are you sure you want to permanently delete these capture files? [y/N]: " CONFIRM
            if [[ "$CONFIRM" =~ ^[Yy]$ ]]; then
                rm -f $FOUND_FILES
                echo -e "${GREEN}✅ Successfully removed stored capture files and freed disk space!${NC}"
            else
                echo -e "${CYAN}Cleanup cancelled.${NC}"
            fi
        fi
        ;;
    q|Q)
        echo "Exiting."
        exit 0
        ;;
    *)
        echo -e "${RED}Invalid option selected: '$CHOICE'. Valid options are 1, 2, 3, 4, 5, 6, 7, q.${NC}"
        exit 1
        ;;
esac
