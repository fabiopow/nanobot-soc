# modules/flow_graph.py

def build_flow_graph(flows):
    """
    Mini-grafico testuale dei flussi:
    - identifica connessioni bidirezionali
    - ordina per volume
    """

    graph = []
    processed = set()

    sorted_flows = sorted(flows.items(), key=lambda x: x[1], reverse=True)

    for flow, count in sorted_flows:
        if flow in processed:
            continue

        src, dst = flow.split(" → ")
        reverse = f"{dst} → {src}"

        if reverse in flows:
            total = count + flows[reverse]
            graph.append(f"{src} ↔ {dst} ({total} pkt bidirezionali)")
            processed.add(flow)
            processed.add(reverse)
        else:
            graph.append(f"{src} → {dst} ({count} pkt)")
            processed.add(flow)

    return graph
