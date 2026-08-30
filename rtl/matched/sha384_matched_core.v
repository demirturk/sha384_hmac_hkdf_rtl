`timescale 1ns/1ps

module sha384_matched_core #(
    parameter integer UNROLL = 1
)(
    input              clk,
    input              rst_n,
    input              start,
    input              init,
    input              finish,
    input      [7:0]   in_data,
    input              in_valid,
    output             in_ready,
    input              in_last,
    output     [383:0] digest,
    output     [7:0]   digest_bytes,
    output             digest_valid,
    output             busy,
    output             done,
    output             error
);

    wire [383:0] digest384_u1_w;
    wire [7:0]   digest_bytes_u1_w;
    wire         digest_valid_u1_w;
    wire         in_ready_u1_w;
    wire         busy_u1_w;
    wire         done_u1_w;
    wire         error_u1_w;

    generate
        if (UNROLL == 1) begin : g_u1
            sha384_matched_tiny_core u_sha384_matched_tiny_core (
                .clk(clk), .rst_n(rst_n), .start(start), .init(init), .finish(finish),
                .in_data(in_data), .in_valid(in_valid), .in_ready(in_ready_u1_w), .in_last(in_last),
                .digest(digest384_u1_w), .digest_bytes(digest_bytes_u1_w), .digest_valid(digest_valid_u1_w),
                .busy(busy_u1_w), .done(done_u1_w), .error(error_u1_w)
            );
        end
    endgenerate

    assign in_ready     = (UNROLL == 1) ? in_ready_u1_w     : 1'b0;
    assign digest       = (UNROLL == 1) ? digest384_u1_w       : 384'd0;
    assign digest_bytes = (UNROLL == 1) ? digest_bytes_u1_w : 8'd0;
    assign digest_valid = (UNROLL == 1) ? digest_valid_u1_w : 1'b0;
    assign busy         = (UNROLL == 1) ? busy_u1_w         : 1'b0;
    assign done         = (UNROLL == 1) ? done_u1_w         : 1'b0;
    assign error        = (UNROLL == 1) ? error_u1_w        : 1'b1;
endmodule
