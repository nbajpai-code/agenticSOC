import os
import argparse
from soc.graph import build_graph
from soc.mitre import format_mitre_mappings

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass  # python-dotenv not installed, assuming env vars set manually


def main():
    parser = argparse.ArgumentParser(description="Agentic SOC Simulation")
    parser.add_argument("--alert", type=str, help="Alert description for simulation", required=False)
    parser.add_argument(
        "--provider",
        type=str,
        choices=["openai", "anthropic", "ollama"],
        help="LLM provider override (defaults to LLM_PROVIDER env var or 'openai')",
    )
    parser.add_argument(
        "--model",
        type=str,
        help="Model name override (defaults to LLM_MODEL env var or provider default)",
    )
    parser.add_argument(
        "--hitl",
        action="store_true",
        help="Pause before the Response Agent for Human-in-the-Loop analyst approval",
    )
    args = parser.parse_args()

    if args.provider:
        os.environ["LLM_PROVIDER"] = args.provider
    if args.model:
        os.environ["LLM_MODEL"] = args.model

    provider = os.getenv("LLM_PROVIDER", "openai").strip().lower()
    if provider == "openai" and not os.getenv("OPENAI_API_KEY"):
        print("[Warning] OPENAI_API_KEY not found in environment. The agents may fail to run.")
        print("Please create a .env file with OPENAI_API_KEY=sk-...")
    elif provider == "anthropic" and not os.getenv("ANTHROPIC_API_KEY"):
        print("[Warning] ANTHROPIC_API_KEY not found in environment. The agents may fail to run.")
        print("Please set ANTHROPIC_API_KEY in your .env file.")
    
    app = build_graph(enable_hitl=args.hitl)
    
    # Example Alert Data
    alert_input = args.alert if args.alert else (
        "High Severity Alert: Suspicious login attempts detected from IP 192.168.1.50 "
        "targeting user 'admin'. Multiple failures followed by a success."
    )
    
    initial_state = {
        "alert_data": {
            "raw": alert_input,
            "severity": "High",
            "source": "SIEM"
        },
        "messages": []
    }
    
    print("-" * 50)
    print("Starting Agentic SOC Workflow")
    print(f"Alert: {alert_input}")
    if args.hitl:
        print("Mode: Human-in-the-Loop (HITL) approval enabled before Response")
    print("-" * 50)
    
    try:
        if args.hitl:
            config = {"configurable": {"thread_id": "soc-session-1"}}
            final_state = app.invoke(initial_state, config=config)
            snapshot = app.get_state(config)

            if snapshot.next and "response" in snapshot.next:
                print("\n" + "=" * 50)
                print("HITL APPROVAL GATE: Review Investigation Before Containment")
                print("=" * 50)
                print(f"Findings:\n{final_state.get('investigation_findings', 'None')}\n")
                if final_state.get("mitre_techniques"):
                    print(f"MITRE ATT&CK: {format_mitre_mappings(final_state['mitre_techniques'])}\n")

                answer = input("Approve proceeding to Response / containment planning? [y/N]: ").strip().lower()
                if answer in ("y", "yes"):
                    app.update_state(config, {"human_approved": True, "containment_status": "approved"})
                    final_state = app.invoke(None, config=config)
                else:
                    app.update_state(config, {"human_approved": False, "containment_status": "rejected"})
                    print("\n>> Containment Halted by Analyst (HITL Rejected) <<")
                    return
        else:
            final_state = app.invoke(initial_state)
        
        print("\n" + "-" * 50)
        print("Workflow Completed")
        print("-" * 50)

        if final_state.get("triage_rationale"):
            confidence = final_state.get("triage_confidence")
            conf_str = f" ({confidence:.0%} confidence)" if isinstance(confidence, (int, float)) else ""
            severity = str(final_state.get("triage_severity", "unknown")).upper()
            print(f"Triage: {severity}{conf_str} — {final_state.get('triage_rationale')}")

        if final_state.get("triage_decision") == "incident":
            if final_state.get("mitre_techniques"):
                print(f"MITRE ATT&CK: {format_mitre_mappings(final_state['mitre_techniques'])}")
            print("\n>> Final Response Plan <<\n")
            print(final_state.get("response_plan"))
        else:
            print("\n>> Alert Dismissed as False Positive <<")
            
    except Exception as e:
        print(f"\n[Error] Workflow Failed: {e}")
        print("Ensure you have a valid OPENAI_API_KEY set.")

if __name__ == "__main__":
    main()
