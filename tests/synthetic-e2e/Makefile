# Single-host synthetic end-to-end forwarding matrix for xpf.
#
#   make selftest     Run unprivileged harness & packet-crafter self-tests (<5s)
#   sudo make         Run every live netns/veth forwarding scenario (<60s)
#   make list         List all scenarios
#   sudo make clean   Remove any stray xpf-e2e-* namespaces or veth links

TESTS := $(sort $(dir $(wildcard [0-9][0-9]-*/run.sh)))
TESTS := $(TESTS:/=)

TEST_TIMEOUT ?= 60
RUN := bash lib/runlab.sh $(TEST_TIMEOUT)

.PHONY: all list selftest clean $(TESTS)

all:
	@fail=0; npass=0; nskip=0; nfail=0; res=""; \
	for t in $(TESTS); do \
	  printf '\n########## %s ##########\n' "$$t"; \
	  $(RUN) "$$t"; rc=$$?; \
	  if [ $$rc -eq 0 ]; then res="$$res\n  PASS  $$t"; npass=$$((npass+1)); \
	  elif [ $$rc -eq 77 ]; then res="$$res\n  SKIP  $$t"; nskip=$$((nskip+1)); \
	  else res="$$res\n  FAIL  $$t"; nfail=$$((nfail+1)); fail=1; fi; \
	done; \
	printf '\n========== summary =========='; printf "$$res\n"; \
	printf '\n  %s passed, %s skipped, %s failed\n' "$$npass" "$$nskip" "$$nfail"; \
	if [ $$nskip -gt 0 ] && [ $$npass -eq 0 ] && [ $$nfail -eq 0 ]; then \
	  echo "  NOTHING RAN: every scenario skipped (run as root with iproute2/netns)." >&2; fail=1; fi; \
	exit $$fail

selftest:
	@bash run.sh --selftest

list:
	@for t in $(TESTS); do echo "  $$t"; done

$(TESTS):
	@$(RUN) "$@"

clean:
	@echo "cleaning stray xpf-e2e-* namespaces and links"
	@for ns in $$(ip netns list 2>/dev/null | awk '{print $$1}' | grep -E '^xpf-e2e-' || true); do \
	  ip netns del "$$ns" 2>/dev/null || true; \
	done
	@for l in $$(ip -o link show 2>/dev/null | awk -F': ' '{print $$2}' | sed 's/@.*//' | grep -E '^xe[0-9]' || true); do \
	  ip link del "$$l" 2>/dev/null || true; \
	done
