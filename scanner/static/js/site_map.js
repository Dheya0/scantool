(() => {
    "use strict";

    const tr = (key, fallback, params) => {
        const translator = window.AEGIS_I18N && window.AEGIS_I18N.t;
        if (typeof translator !== "function") return fallback;
        const value = translator(key, params);
        return value === key ? fallback : value;
    };

    const dataElement = document.getElementById("site-map-data");
    const svg = document.getElementById("site-map-svg");
    const viewport = document.getElementById("site-map-viewport");
    const canvas = document.getElementById("map-canvas");
    if (!dataElement || !svg || !viewport || !canvas) return;

    let graph;
    try {
        graph = JSON.parse(dataElement.textContent || "{}");
    } catch (error) {
        document.getElementById("map-render-status").textContent = tr("sm.map_read_error", "Could not read the application map data.");
        return;
    }

    const allNodes = Array.isArray(graph.nodes) ? graph.nodes : [];
    const allEdges = Array.isArray(graph.edges) ? graph.edges : [];
    const nodeByKey = new Map(allNodes.map(node => [node.key, node]));
    const search = document.getElementById("map-search");
    const typeFilter = document.getElementById("map-filter");
    const details = document.getElementById("map-node-details");
    const status = document.getElementById("map-render-status");

    const columns = {
        site: 0, host: 1, network_port: 2, messaging_server: 2, route_group: 3,
        route: 4, api_endpoint: 4, websocket_endpoint: 4, event_stream: 4, rpc_endpoint: 4,
        form: 5, workflow: 5, static_asset: 5, api_operation: 5, rpc_method: 5, rpc_field: 5,
        technology: 6, protocol: 6, api_contract: 6, identity_provider: 6,
        api_type: 6, api_field: 6, rpc_type: 6, message_channel: 6,
        finding: 7
    };
    const colors = {
        site: "#7887ff", host: "#7887ff", network_port: "#e6a23c", messaging_server: "#e6a23c",
        route_group: "#35b6d4", route: "#35b6d4", api_endpoint: "#35b6d4",
        websocket_endpoint: "#35b6d4", event_stream: "#35b6d4", rpc_endpoint: "#35b6d4",
        form: "#a78bfa", workflow: "#a78bfa", static_asset: "#a78bfa", api_operation: "#a78bfa",
        rpc_method: "#a78bfa", rpc_field: "#a78bfa",
        technology: "#40c98b", protocol: "#40c98b", api_contract: "#40c98b",
        identity_provider: "#54c4a4", api_type: "#54c4a4", api_field: "#54c4a4",
        rpc_type: "#54c4a4", message_channel: "#54c4a4", finding: "#f08a68"
    };
    const svgNS = "http://www.w3.org/2000/svg";
    const width = 1800;
    const columnX = [70, 290, 510, 730, 950, 1170, 1400, 1670];
    let transform = { x: 0, y: 0, scale: 1 };
    let selectedId = "";
    let drag = null;

    function el(name, attrs = {}, text = null) {
        const element = document.createElementNS(svgNS, name);
        Object.entries(attrs).forEach(([key, value]) => element.setAttribute(key, String(value)));
        if (text !== null) element.textContent = String(text);
        return element;
    }

    function currentNodes() {
        const query = (search.value || "").trim().toLocaleLowerCase();
        const type = typeFilter.value;
        return allNodes.filter(node => {
            if (type === "critical" && !["critical", "high"].includes(node.attributes?.route_risk)) return false;
            if (type && type !== "critical" && node.type !== type) return false;
            if (!query) return true;
            const searchable = [
                node.label, node.locator, node.type,
                JSON.stringify(node.attributes || {})
            ].join(" ").toLocaleLowerCase();
            return searchable.includes(query);
        });
    }

    function assignPositions(nodes) {
        const layers = Array.from({ length: columnX.length }, () => []);
        const layerByKey = new Map();
        nodes.forEach(node => {
            const requestedLayer = node.attributes && Number.isInteger(node.attributes.layout_layer)
                ? node.attributes.layout_layer : null;
            const layer = node.type === "cluster"
                ? requestedLayer
                : (columns[node.type] ?? 2);
            if (layer !== null && layers[layer]) {
                layers[layer].push(node);
                layerByKey.set(node.key, layer);
            }
        });

        // Order each layer by its upstream relationships rather than by label
        // alone. This makes routes from the same host/group sit together.
        const predecessors = new Map();
        allEdges.forEach(edge => {
            if (!predecessors.has(edge.target_key)) predecessors.set(edge.target_key, []);
            predecessors.get(edge.target_key).push(edge.source_key);
        });
        const rankByKey = new Map();
        layers.forEach(layer => {
            layer.sort((a, b) => String(a.label).localeCompare(String(b.label)));
            layer.forEach((node, index) => rankByKey.set(node.key, (index + 1) / (layer.length + 1)));
        });
        for (let pass = 0; pass < 3; pass += 1) {
            for (let layerIndex = 1; layerIndex < layers.length; layerIndex += 1) {
                const current = layers[layerIndex];
                const barycenter = node => {
                    const ranks = (predecessors.get(node.key) || [])
                        .map(key => rankByKey.get(key))
                        .filter(value => Number.isFinite(value));
                    if (!ranks.length) return null;
                    return ranks.reduce((sum, value) => sum + value, 0) / ranks.length;
                };
                current.sort((a, b) => {
                    const rankA = barycenter(a);
                    const rankB = barycenter(b);
                    if (rankA !== null && rankB !== null && Math.abs(rankA - rankB) > 0.0001) {
                        return rankA - rankB;
                    }
                    if (rankA !== null && rankB === null) return -1;
                    if (rankA === null && rankB !== null) return 1;
                    return String(a.label).localeCompare(String(b.label));
                });
                current.forEach((node, index) => {
                    rankByKey.set(node.key, (index + 1) / (current.length + 1));
                });
            }
        }

        // Preserve a readable overview without severing the relationships of
        // the omitted nodes. Hidden items are grouped by type and every edge
        // is redirected to the corresponding cluster node for this view only.
        const maxNodesPerLayer = 18;
        const layoutNodes = [];
        const hiddenToCluster = new Map();
        let hiddenCount = 0;
        const typeLabels = {
            route: tr("sm.type.paths", "Routes"),
            api_endpoint: tr("sm.type.api", "API endpoints"),
            static_asset: tr("sm.type.static_assets", "Static assets"),
            form: tr("sm.type.forms", "Forms"),
            technology: tr("sm.type.technology", "Technologies"),
            protocol: tr("sm.type.protocol", "Protocols"),
            workflow: tr("sm.type.workflows", "Workflows"),
            api_operation: tr("sm.type.api_operation", "API operations"),
            api_field: tr("sm.type.api_fields", "API fields"),
            rpc_endpoint: tr("sm.type.rpc_endpoint", "RPC endpoints"),
            rpc_method: tr("sm.type.rpc_method", "RPC methods"),
            finding: tr("sm.type.finding", "Findings")
        };
        layers.forEach((layer, index) => {
            if (layer.length <= maxNodesPerLayer) {
                layoutNodes.push(...layer);
                return;
            }
            const visible = layer.slice(0, maxNodesPerLayer);
            const hidden = layer.slice(maxNodesPerLayer);
            layoutNodes.push(...visible);
            hiddenCount += hidden.length;
            const grouped = new Map();
            hidden.forEach(node => {
                const type = node.type || "other";
                if (!grouped.has(type)) grouped.set(type, []);
                grouped.get(type).push(node);
            });
            grouped.forEach((items, type) => {
                const clusterKey = `__site_map_cluster_${index}_${type}`;
                items.forEach(item => hiddenToCluster.set(item.key, clusterKey));
                layoutNodes.push({
                    id: clusterKey,
                    key: clusterKey,
                    type: "cluster",
                    label: `+${items.length} ${typeLabels[type] || type}`,
                    locator: "",
                    attributes: {
                        layout_layer: index,
                        cluster_count: items.length,
                        hidden_labels: items.slice(0, 120).map(item => ({
                            key: item.key,
                            type: item.type,
                            label: item.label,
                            locator: item.locator
                        }))
                    }
                });
            });
        });

        let maxCount = 1;
        layers.forEach((layer, index) => {
            const visibleCount = layoutNodes.filter(node =>
                node.type === "cluster"
                    ? node.attributes.layout_layer === index
                    : layerByKey.get(node.key) === index
            ).length;
            maxCount = Math.max(maxCount, visibleCount);
        });
        const height = Math.max(620, maxCount * 58 + 110);
        const positions = new Map();
        layers.forEach((layer, index) => {
            const visibleLayer = layoutNodes.filter(node =>
                node.type === "cluster"
                    ? node.attributes.layout_layer === index
                    : layerByKey.get(node.key) === index
            );
            const spacing = height / (visibleLayer.length + 1);
            visibleLayer.forEach((node, itemIndex) => {
                positions.set(node.key, { x: columnX[index], y: spacing * (itemIndex + 1) });
            });
        });
        return { positions, height, layoutNodes, hiddenCount, hiddenToCluster };
    }

    function resetTransform() {
        transform = { x: 0, y: 0, scale: 1 };
        applyTransform();
    }

    function applyTransform() {
        viewport.setAttribute(
            "transform",
            `translate(${transform.x} ${transform.y}) scale(${transform.scale})`
        );
    }

    function renderDetails(node) {
        if (node && node.type === "cluster") {
            details.replaceChildren();
            const heading = document.createElement("strong");
            heading.textContent = node.label || tr("sm.cluster_count", "Clustered elements");
            const note = document.createElement("p");
            note.className = "small text-secondary mt-2";
            note.textContent = tr("sm.cluster_note", "These elements are grouped to simplify the graph. Select an item to view it and its real relationships.", { n: items.length });
            const list = document.createElement("div");
            list.className = "cluster-item-list";
            (node.attributes?.hidden_labels || []).forEach(item => {
                const openItem = document.createElement("button");
                openItem.type = "button";
                openItem.className = "btn btn-sm btn-outline-secondary text-start w-100 mb-1";
                openItem.textContent = (item.type || tr("sm.generic.item", "Item")) + " · " + (item.label || item.locator || tr("sm.generic.no_name", "Unnamed"));
                openItem.addEventListener("click", () => {
                    const original = nodeByKey.get(item.key);
                    if (!original) return;
                    search.value = original.label || "";
                    typeFilter.value = "";
                    selectedId = original.id || original.key;
                    render();
                    renderDetails(original);
                });
                list.appendChild(openItem);
            });
            details.replaceChildren(heading, note, list);
            return;
        }
        if (!node) {
            details.textContent = tr("sm.select_hint_short", "Select a node to view its details.");
            return;
        }
        const relatedEdges = allEdges.filter(edge =>
            edge.source_key === node.key || edge.target_key === node.key
        );
        const related = relatedEdges.map(edge => {
            const otherKey = edge.source_key === node.key ? edge.target_key : edge.source_key;
            const other = nodeByKey.get(otherKey);
            return {
                relationship: edge.type,
                direction: edge.source_key === node.key ? "outgoing" : "incoming",
                asset: other ? other.label : otherKey.slice(0, 16)
            };
        });
        details.replaceChildren();
        const risk = node.attributes?.route_risk;
        if (["critical", "high"].includes(risk) && ["route", "api_endpoint"].includes(node.type)) {
            const categories = Array.isArray(node.attributes.route_risk_categories)
                ? node.attributes.route_risk_categories : [];
            const signals = Array.isArray(node.attributes.route_risk_signals)
                ? node.attributes.route_risk_signals : [];
            const actionRoute = categories.includes("state_changing_action");
            const actionMarkers = new Set([
                "create", "update", "delete", "remove", "destroy", "transfer",
                "checkout", "purchase", "unsubscribe", "revoke", "logout", "reset",
                "upload", "submit", "confirm", "approve", "disable", "enable",
                "cancel", "restore", "import", "archive", "publish", "withdraw",
                "deposit", "payout"
            ]);
            const unsafeAction = actionRoute || signals.some(signal => actionMarkers.has(String(signal).toLowerCase()));
            const warning = document.createElement("div");
            warning.className = "critical-route-warning" + (risk === "high" ? " high" : "");
            const heading = document.createElement("div");
            heading.className = "fw-bold mb-1";
            heading.textContent = risk === "critical" ? tr("sm.route.critical_prompt", "Critical route — explicit authorization required") : tr("sm.route.sensitive_prompt", "High-sensitivity route — review required");
            const reason = document.createElement("div");
            reason.className = "small text-secondary mb-2";
            reason.textContent = tr("sm.indicators", "Indicators") + ": " + (signals.join(", ") || categories.join(", "));
            warning.append(heading, reason);

            if (unsafeAction) {
                const blocked = document.createElement("div");
                blocked.className = "small text-warning";
                blocked.textContent = tr("sm.state_changing_blocked", "This route appears to perform a state-changing action. It is displayed on the map and automatic active probes are disabled.");
                warning.appendChild(blocked);
            } else {
                const activeButton = document.createElement("button");
                activeButton.type = "button";
                activeButton.className = "btn btn-sm btn-danger fw-bold";
                activeButton.textContent = tr("sm.request_test", "Request a limited active test for this route");
                activeButton.addEventListener("click", () => {
                    const dialog = document.getElementById("critical-route-authorization-dialog");
                    const routeKey = document.getElementById("critical-route-key");
                    const targetInput = document.getElementById("critical-route-target-url");
                    const locatorLabel = document.getElementById("critical-route-selected-locator");
                    const reasonLabel = document.getElementById("critical-route-selected-reason");
                    const queryNames = Array.isArray(node.attributes.query_parameter_names)
                        ? node.attributes.query_parameter_names : [];
                    let target = String(node.locator || "");
                    if (queryNames.length && !target.includes("?")) {
                        target += "?" + queryNames.map(name =>
                            encodeURIComponent(name) + "=" + encodeURIComponent("ESSCAN_TEST")
                        ).join("&");
                    }
                    routeKey.value = node.key;
                    targetInput.value = target;
                    locatorLabel.textContent = node.locator;
                    reasonLabel.textContent = categories.join(", ") + " — " + signals.join(", ");
                    dialog.showModal();
                });
                warning.appendChild(activeButton);
            }
            details.appendChild(warning);
        }

        const pre = document.createElement("pre");
        pre.textContent = JSON.stringify({
            type: node.type,
            label: node.label,
            locator: node.locator,
            attributes: node.attributes || {},
            relationships: related
        }, null, 2);
        details.appendChild(pre);
    }

    function render() {
        const nodes = currentNodes();
        const { positions, height, layoutNodes, hiddenCount, hiddenToCluster } = assignPositions(nodes);
        const visible = new Set(layoutNodes.map(node => node.key));
        const resolveCluster = key => hiddenToCluster.get(key) || key;
        const groupedEdges = new Map();
        allEdges.forEach(edge => {
            const sourceKey = resolveCluster(edge.source_key);
            const targetKey = resolveCluster(edge.target_key);
            if (!visible.has(sourceKey) || !visible.has(targetKey) || sourceKey === targetKey) return;
            const edgeKey = sourceKey + "->" + targetKey;
            if (!groupedEdges.has(edgeKey)) groupedEdges.set(edgeKey, {
                source_key: sourceKey, target_key: targetKey, types: new Set(), count: 0
            });
            const grouped = groupedEdges.get(edgeKey);
            grouped.types.add(edge.type || "relationship");
            grouped.count += 1;
        });
        const edges = Array.from(groupedEdges.values()).map(edge => ({
            ...edge,
            type: Array.from(edge.types).slice(0, 3).join(" · ") + (edge.count > 1 ? " · ×" + edge.count : "")
        }));

        svg.setAttribute("viewBox", `0 0 ${width} ${height}`);
        svg.setAttribute("height", height);
        viewport.replaceChildren();

        const defs = el("defs");
        const marker = el("marker", {
            id: "map-arrow", markerWidth: 8, markerHeight: 8,
            refX: 6, refY: 3, orient: "auto", markerUnits: "strokeWidth"
        });
        marker.appendChild(el("path", {
            d: "M0,0 L0,6 L6,3 z",
            fill: getComputedStyle(document.documentElement).getPropertyValue("--es-muted").trim() || "#77819b"
        }));
        defs.appendChild(marker);
        viewport.appendChild(defs);

        const labels = [
            tr("sm.scope", "Scope"), tr("sm.hosts", "Hosts"), tr("sm.ports_services", "Ports & services"), tr("sm.path_groups", "Route groups"),
            tr("sm.paths_services", "Paths & services"), tr("sm.operations_forms", "Operations & forms"), tr("sm.schemas", "Schemas, technologies & identity"), tr("sm.results", "Findings")
        ];
        labels.forEach((label, index) => {
            const x = columnX[index];
            viewport.appendChild(el("text", {
                x, y: 32, "text-anchor": "middle",
                fill: getComputedStyle(document.documentElement).getPropertyValue("--es-muted").trim() || "#8792ad", "font-size": 13, "font-weight": 700
            }, label));
            viewport.appendChild(el("line", {
                x1: x, y1: 48, x2: x, y2: height - 24,
                stroke: getComputedStyle(document.documentElement).getPropertyValue("--es-line").trim() || "rgba(137,149,180,.09)", "stroke-dasharray": "3 9"
            }));
        });

        edges.forEach(edge => {
            const source = positions.get(edge.source_key);
            const target = positions.get(edge.target_key);
            if (!source || !target) return;
            const middle = (source.x + target.x) / 2;
            const path = el("path", {
                d: `M ${source.x} ${source.y} C ${middle} ${source.y}, ${middle} ${target.y}, ${target.x} ${target.y}`,
                class: "site-map-edge",
                "marker-end": "url(#map-arrow)"
            });
            const title = el("title", {}, edge.type || "relationship");
            path.appendChild(title);
            viewport.appendChild(path);
        });

        layoutNodes.forEach(node => {
            const point = positions.get(node.key);
            if (!point) return;
            const isCluster = node.type === "cluster";
            const group = el("g", {
                class: "site-map-node"
                    + (isCluster ? " cluster" : "")
                    + (node.attributes?.route_risk === "critical" ? " critical-route" : "")
                    + (node.attributes?.route_risk === "high" ? " high-risk-route" : "")
                    + ((node.id || node.key) === selectedId ? " selected" : ""),
                transform: `translate(${point.x} ${point.y})`,
                role: "button",
                tabindex: 0,
                "aria-label": `${node.type}: ${node.label}`
            });
            group.appendChild(el("circle", {
                cx: 0, cy: 0,
                r: isCluster ? 13 : node.type === "site" ? 19 : node.type === "host" ? 15 : 10,
                fill: colors[node.type] || (isCluster ? "#64748b" : "#8b95ad")
            }));
            let label = String(node.label || node.type);
            if (label.length > 36) label = label.slice(0, 33) + "…";
            group.appendChild(el("text", {
                x: 0, y: 28, "text-anchor": "middle"
            }, label));
            group.appendChild(el("text", {
                x: 0, y: 43, "text-anchor": "middle", class: "node-subtitle"
            }, isCluster ? tr("sm.cluster_count", "clustered elements", { n: node.attributes.cluster_count }) : node.type.replaceAll("_", " ")));
            const risk = node.attributes?.route_risk;
            const riskText = risk
                ? ` · ${tr("sm.route_level", "Route level")}: ${risk} · ${tr("sm.categories", "Categories")}: ${(node.attributes.route_risk_categories || []).join(", ")} · ${tr("sm.test_policy", "Test policy: ")}${node.attributes.active_test_policy || "review"}`
                : "";
            group.appendChild(el("title", {}, isCluster
                ? tr("sm.cluster_note", "Grouped items; use search or filters to reveal them", { n: node.attributes.cluster_count })
                : `${node.type} · ${node.locator || node.label}${riskText}`));
            group.addEventListener("click", () => {
                selectedId = node.id;
                renderDetails(node);
                render();
            });
            group.addEventListener("keydown", event => {
                if (event.key === "Enter" || event.key === " ") {
                    event.preventDefault();
                    selectedId = node.id || node.key;
                    renderDetails(node);
                    render();
                }
            });
            viewport.appendChild(group);
        });

        const shownCount = layoutNodes.filter(node => node.type !== "cluster").length;
        status.textContent =
            tr("sm.search_matches", "Search matches: {n} · visible: {v} · clustered: {h} · relations: {r}", { n: nodes.length, v: shownCount, h: hiddenCount, r: edges.length });
        if (!nodes.length) {
            const message = el("text", {
                x: width / 2, y: height / 2, "text-anchor": "middle",
                fill: getComputedStyle(document.documentElement).getPropertyValue("--es-muted").trim() || "#9ba4bd", "font-size": 18
            }, tr("sm.no_match", "No elements match the current filters."));
            viewport.appendChild(message);
        }
        applyTransform();
    }


    const adaptiveRows = Array.from(document.querySelectorAll("[data-adaptive-plan-row]"));
    const adaptiveSearch = document.getElementById("adaptive-plan-search");
    const adaptiveDecision = document.getElementById("adaptive-plan-decision");
    const adaptivePriority = document.getElementById("adaptive-plan-priority");
    const adaptiveCount = document.getElementById("adaptive-plan-count");
    const adaptiveEmpty = document.getElementById("adaptive-plan-empty");

    function filterAdaptivePlan() {
        if (!adaptiveRows.length) return;
        const query = (adaptiveSearch?.value || "").trim().toLocaleLowerCase();
        const decision = adaptiveDecision?.value || "";
        const priority = adaptivePriority?.value || "";
        let visible = 0;
        adaptiveRows.forEach(row => {
            const score = Number(row.dataset.score || 0);
            const priorityMatch = !priority
                || (priority === "critical" && score >= 80)
                || (priority === "high" && score >= 60 && score < 80)
                || (priority === "normal" && score >= 35 && score < 60)
                || (priority === "low" && score < 35);
            const matches = (!query || (row.dataset.search || "").includes(query))
                && (!decision || row.dataset.decision === decision)
                && priorityMatch;
            row.hidden = !matches;
            if (matches) visible += 1;
        });
        if (adaptiveCount) adaptiveCount.textContent = tr("sm.showing_tasks", "Showing {a} of {b} tasks", { a: visible, b: adaptiveRows.length });
        if (adaptiveEmpty) adaptiveEmpty.hidden = visible !== 0;
    }

    adaptiveSearch?.addEventListener("input", filterAdaptivePlan);
    adaptiveDecision?.addEventListener("change", filterAdaptivePlan);
    adaptivePriority?.addEventListener("change", filterAdaptivePlan);
    filterAdaptivePlan();

    // Make approval decisions actionable from the planner, not just descriptive.
    // The operator is already authenticated; open the matching node and expose
    // its risk review. Only safe-to-probe routes receive the explicit dialog.
    document.querySelectorAll("[data-open-risk-review]").forEach(button => {
        button.addEventListener("click", () => {
            const node = nodeByKey.get(button.dataset.openRiskReview);
            if (!node) {
                status.textContent = tr("sm.route_not_found", "Could not find the route linked to this task in the graph.");
                return;
            }
            search.value = "";
            typeFilter.value = "";
            selectedId = node.id || node.key;
            render();
            renderDetails(node);
            const panel = details.closest(".site-map-panel");
            if (panel) panel.scrollIntoView({ behavior: "smooth", block: "center" });
            const activeRequestButton = Array.from(details.querySelectorAll("button"))
                .find(item => item.textContent.includes(tr("sm.active_test", "Request a limited active test")));
            if (activeRequestButton) {
                activeRequestButton.focus();
                activeRequestButton.click();
            } else {
                details.setAttribute("tabindex", "-1");
                details.focus({ preventScroll: true });
            }
        });
    });

    const activeDialog = document.getElementById("critical-route-authorization-dialog");
    const closeActiveDialog = () => {
        if (activeDialog?.open) activeDialog.close();
    };
    document.getElementById("critical-route-dialog-close")?.addEventListener("click", closeActiveDialog);
    document.getElementById("critical-route-dialog-cancel")?.addEventListener("click", closeActiveDialog);
    document.getElementById("critical-route-authorization-form")?.addEventListener("submit", event => {
        const submit = document.getElementById("critical-route-submit");
        if (!event.currentTarget.reportValidity()) {
            event.preventDefault();
            return;
        }
        submit.disabled = true;
        submit.textContent = tr("sm.sending_approval", "Recording approval and dispatching the test...");
    });

    search.addEventListener("input", render);
    typeFilter.addEventListener("change", render);
    document.getElementById("map-reset").addEventListener("click", resetTransform);
    document.getElementById("map-zoom-in").addEventListener("click", () => {
        transform.scale = Math.min(2.5, transform.scale * 1.2);
        applyTransform();
    });
    document.getElementById("map-zoom-out").addEventListener("click", () => {
        transform.scale = Math.max(0.45, transform.scale / 1.2);
        applyTransform();
    });

    canvas.addEventListener("wheel", event => {
        event.preventDefault();
        const factor = event.deltaY < 0 ? 1.08 : 0.92;
        transform.scale = Math.max(0.45, Math.min(2.5, transform.scale * factor));
        applyTransform();
    }, { passive: false });

    canvas.addEventListener("pointerdown", event => {
        if (event.target.closest && event.target.closest(".site-map-node")) return;
        drag = { x: event.clientX, y: event.clientY, originX: transform.x, originY: transform.y };
        canvas.setPointerCapture(event.pointerId);
    });
    canvas.addEventListener("pointermove", event => {
        if (!drag) return;
        transform.x = drag.originX + (event.clientX - drag.x);
        transform.y = drag.originY + (event.clientY - drag.y);
        applyTransform();
    });
    canvas.addEventListener("pointerup", () => { drag = null; });
    canvas.addEventListener("pointercancel", () => { drag = null; });

    document.addEventListener("aegis:themechange", () => render());
    render();
})();
