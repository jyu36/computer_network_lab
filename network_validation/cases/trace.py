"""Executable trace scenarios; network operations live in environment.py."""


def test_action_trace(environment):
    """Run the trace behavior check in a fresh experiment."""
    for step_number, event_step in enumerate(environment.test_case["steps"], 1):
        environment.checkpoint = event_step.get("label", "trace_step_%03d" % step_number)
        environment.recorded_events.append(
            {
                "trace_step": step_number,
                "checkpoint": environment.checkpoint,
                "action": event_step,
            }
        )
        event_operation = event_step["op"]
        if event_operation == "learn":
            environment.checkpoint = "learning"
            environment.learn_host_locations()
        elif event_operation == "cache":
            environment.establish_cached_forwarding(
                event_step["source"], event_step["destination"]
            )
        elif event_operation == "observe":
            environment.assert_packet_delivery(
                event_step["source"],
                event_step["destination"],
                list(event_step["expect"]),
                event_step["expect"],
            )
        elif event_operation == "move":
            environment.relocate_host_port(event_step["host"])
        elif event_operation == "policy":
            environment.replace_destination_blocklist(event_step["blocked"])
        elif event_operation == "invalid_policy":
            previous_blocklist = environment.get_controller_status()["blocked"]
            environment.send_controller_request(
                "PUT", "policy", event_step["body"], expected_http_status=400
            )
            assert environment.get_controller_status()["blocked"] == previous_blocklist, (
                "Invalid input mutated policy"
            )
        else:
            raise ValueError("Unknown trace operation: " + event_operation)
