#include "../../include/TUI/view.hpp"
#include "ftxui/dom/table.hpp"

using namespace ftxui;
ftxui::Element View::render(const StatsSnapshot &data, const std::string &interface, const std::string &filter,
							bool capture_finished, std::chrono::seconds timer) {
	auto header = render_header(data, interface, filter);

	auto transport_section = hbox({
								 render_transport(data) | flex,
								 separator(),
								 render_application(data) | flex,
								 separator(),
								 render_pairs(data) | flex,
							 }) |
							 border;

	auto ip_section = hbox({render_ip(data) | border | size(HEIGHT, LESS_THAN, 10) | frame | vscroll_indicator,

							render_bandwidth(data) | border | flex});

	auto left_panel = vbox({
						  transport_section,
						  separator(),
						  ip_section,
					  }) |
					  flex_grow;

	auto right_panel = render_packets(data) | border | size(WIDTH, EQUAL, 100) | frame | vscroll_indicator;

	auto body = hbox({
					left_panel,
					separator(),
					right_panel,
				}) |
				flex;

	auto footer = render_footer(capture_finished, timer);

	return vbox({
		header,
		separator(),
		body,
		separator(),
		footer,
	});
}
/**
 * @brief Renders top header section.
 *
 * Displays:
 *  - Application title
 *  - Active interface
 *  - Active filter
 *  - Traffic summary
 */
ftxui::Element View::render_header(const StatsSnapshot &data, const std::string &interface, const std::string &filter) {
	return hbox({
			   vbox({
				   text("Network Traffic Analyzer") | bold,
				   text("Interface: " + interface),
				   text("Filter: " + filter),
			   }) | flex,
			   separator(),
			   render_stats(data) | flex,
		   }) |
		   border;
}

ftxui::Element View::render_stats(const StatsSnapshot &data) {
	return vbox({text("=== Traffic summary ===") | bold, text("Total packets: " + std::to_string(data.total_p)),
				 text(std::format("Total bytes  : {:.2f} MB", data.total_b / (1024.0 * 1024.0))),
				 text(std::format("Packet rate  : {:.0f} pkt/s (max {:.0f})", data.packets_per_sec,
								   data.max_packets_per_sec))}) |
		   flex;
}

ftxui::Element View::render_footer(bool capture_finished, std::chrono::seconds timer) {
	return Element({capture_finished
						? text("Capture finished (" + std::format("{}", timer) + "). Press 'q' or Esc to exit.") |
							  bold | color(Color::Yellow) | center
						: text("time: " + std::format("{}", timer) + ". Press 'q' or Esc to exit.") | center |
							  size(HEIGHT, EQUAL, 1)});
}
ftxui::Element View::render_transport(const StatsSnapshot &data) {
	Table table(data.transport_rows);
	table.SelectAll().Border(LIGHT);

	table.SelectRow(0).Decorate(bold);
	table.SelectRow(0).SeparatorVertical(LIGHT);
	table.SelectRow(0).Decorate(bold);
	table.SelectRow(0).Border(DOUBLE);

	// Color-code the protocol column so operators can jump straight to
	// anomalies (unexpected UDP, unknown protocols) without reading rows.
	// Note: FTXUI's SelectCell takes (column, row).
	for (std::size_t row = 1; row < data.transport_rows.size(); ++row) {
		if (data.transport_rows[row].empty()) {
			continue;
		}
		const std::string &proto = data.transport_rows[row][0];
		Color cell_color = Color::Red; // unknown / other
		if (proto == "TCP") {
			cell_color = Color::Blue;
		} else if (proto == "UDP") {
			cell_color = Color::Green;
		} else if (proto == "ICMP" || proto == "ICMP6") {
			cell_color = Color::Yellow;
		} else if (proto == "IGMP") {
			cell_color = Color::Magenta;
		}
		table.SelectCell(0, static_cast<int>(row)).Decorate(color(cell_color));
	}

	return vbox({text("=== Transport protocols === ") | bold, table.Render()}) | flex;
}
ftxui::Element View::render_application(const StatsSnapshot &data) {
	Table table(data.app_rows);
	table.SelectAll().Border(LIGHT);

	table.SelectRow(0).Decorate(bold);
	table.SelectRow(0).SeparatorVertical(LIGHT);
	table.SelectRow(0).Decorate(bold);
	table.SelectRow(0).Border(DOUBLE);

	return vbox({text("=== Application protocols ===") | bold, table.Render()}) | flex;
}
ftxui::Element View::render_ip(const StatsSnapshot &data) {

	Table table(data.rows);
	table.SelectAll().Border(LIGHT);

	table.SelectRow(0).Decorate(bold);
	table.SelectRow(0).SeparatorVertical(LIGHT);
	table.SelectRow(0).Decorate(bold);
	table.SelectRow(0).Border(DOUBLE);

	return vbox({text("=== Top IP addresses ===") | bold,

				 table.Render()}) |
		   flex;
}
ftxui::Element View::render_pairs(const StatsSnapshot &data) {
	Table table(data.pairs_rows);
	table.SelectAll().Border(LIGHT);

	table.SelectRow(0).Decorate(bold);
	table.SelectRow(0).SeparatorVertical(LIGHT);
	table.SelectRow(0).Decorate(bold);
	table.SelectRow(0).Border(DOUBLE);

	return vbox({text("=== Top communication pairs ===") | bold, table.Render()}) | flex;
}
/**
 * @brief Renders bandwidth graph.
 *
 * Displays last 50 samples.
 * Scales dynamically based on max bandwidth.
 */

ftxui::Element View::render_bandwidth(const StatsSnapshot &data) {

	GraphFunction fn = [data](int width, int height) {
		std::vector<int> output(width, 0);

		if (data.bandwidth_history.size() < 2) {
			return output;
		}

		const size_t n = data.bandwidth_history.size();
		const size_t start = n > 50 ? n - 50 : 0;

		double max_bw = 1.0;
		for (size_t i = start; i < n; ++i) {
			max_bw = std::max(max_bw, data.bandwidth_history[i].bytes_per_sec);
		}

		for (int x = 0; x < width; ++x) {
			const double t = static_cast<double>(x) / static_cast<double>(width - 1);

			const double idx_f = static_cast<double>(start) + t * static_cast<double>(n - start - 1);
			const size_t i0 = static_cast<size_t>(idx_f);
			const size_t i1 = std::min(i0 + 1, n - 1);

			const double frac = idx_f - static_cast<double>(i0);
			const double bw = data.bandwidth_history[i0].bytes_per_sec * (1.0 - frac) +
							  data.bandwidth_history[i1].bytes_per_sec * frac;

			const double v = bw / max_bw;
			output[x] = static_cast<int>(v * static_cast<double>(height - 1));
		}

		return output;
	};
	return vbox({
		text(std::format(" Bandwidth: {:.2f} KB / max: {:.2f} KB", data.bandwidth, data.max_bandwidth)) | bold,
		graph(fn) | size(HEIGHT, EQUAL, 20) | size(WIDTH, EQUAL, 60) | border | color(Color::Green),
	});
}
ftxui::Element View::render_packets(const StatsSnapshot &data) {
	Table table(data.packets_rows);
	table.SelectAll().Border(LIGHT);

	table.SelectRow(0).Decorate(bold);
	table.SelectRow(0).SeparatorVertical(LIGHT);
	table.SelectRow(0).Decorate(bold);
	table.SelectRow(0).Border(DOUBLE);
	return vbox({text("=== Packets ===") | bold,

				 table.Render() | flex}) |
		   flex;
}
