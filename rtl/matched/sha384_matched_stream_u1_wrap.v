`timescale 1ns/1ps
`include "sha384_service_defs.vh"

module sha384_matched_stream_u1_wrap #(
    parameter LEN_W = 32
)(
    input  wire              clk,
    input  wire              rst_sync,

    input  wire              start_valid,
    output wire              start_ready,
    input  wire [LEN_W-1:0]  msg_len,

    input  wire              s_valid,
    output wire              s_ready,
    input  wire [31:0]       s_data,
    input  wire [3:0]        s_keep,
    input  wire              s_last,

    output reg  [383:0]      digest,
    output reg               digest_valid,
    output reg               busy,
    output reg               done,
    output reg               error,
    output reg  [31:0]       status
);
    localparam ST_IDLE          = 4'd0;
    localparam ST_CORE_START    = 4'd1;
    localparam ST_EMPTY_WAIT    = 4'd2;
    localparam ST_STREAM        = 4'd3;
    localparam ST_FEED          = 4'd4;
    localparam ST_WAIT_DIGEST   = 4'd5;
    localparam ST_DONE          = 4'd6;
    localparam ST_ERR           = 4'd7;

    reg [3:0] state_reg;

    reg [LEN_W-1:0] bytes_rem_reg;
    reg [31:0]      beat_data_reg;
    reg [2:0]       beat_count_reg;
    reg [2:0]       byte_idx_reg;
    reg             beat_valid_reg;
    reg             beat_final_reg;

    reg             core_start_reg;
    reg             core_init_reg;
    reg             core_finish_reg;
    reg [7:0]       core_in_data_reg;
    reg             core_in_valid_reg;
    reg             core_in_last_reg;

    wire            core_rst_n_w;
    wire            core_in_ready_w;
    wire [383:0]    core_digest_w;
    wire [7:0]      core_digest_bytes_w;
    wire            core_digest_valid_w;
    wire            core_busy_w;
    wire            core_done_w;
    wire            core_error_w;

    wire [2:0]      keep_count_w;
    wire            keep_valid_w;
    wire            s_accept_w;
    wire            current_byte_last_w;
    wire            final_message_beat_w;
    wire            full_middle_beat_w;
    wire            valid_final_beat_w;
    wire            valid_middle_beat_w;
    wire            beat_protocol_ok_w;

    assign core_rst_n_w = !rst_sync;
    assign start_ready  = (state_reg == ST_IDLE) || (state_reg == ST_DONE) || (state_reg == ST_ERR);
    assign s_ready      = (state_reg == ST_STREAM) && !beat_valid_reg && !error;
    assign s_accept_w   = s_valid && s_ready;

    assign final_message_beat_w = (bytes_rem_reg <= {{(LEN_W-3){1'b0}}, 3'd4});
    assign full_middle_beat_w   = (bytes_rem_reg >  {{(LEN_W-3){1'b0}}, 3'd4});
    assign valid_final_beat_w   = final_message_beat_w && s_last && ({{(LEN_W-3){1'b0}}, keep_count_w} == bytes_rem_reg);
    assign valid_middle_beat_w  = full_middle_beat_w && !s_last && (keep_count_w == 3'd4);
    assign beat_protocol_ok_w   = keep_valid_w && (keep_count_w != 3'd0) && (valid_final_beat_w || valid_middle_beat_w);
    assign current_byte_last_w  = beat_final_reg && (byte_idx_reg == (beat_count_reg - 3'd1));

    keep_count32 u_keep_count32 (
        .keep       (s_keep),
        .count      (keep_count_w),
        .valid_mask (keep_valid_w)
    );

    sha384_matched_core #(.UNROLL(1)) u_sha384_matched_core (
        .clk          (clk),
        .rst_n        (core_rst_n_w),
        .start        (core_start_reg),
        .init         (core_init_reg),
        .finish       (core_finish_reg),
        .in_data      (core_in_data_reg),
        .in_valid     (core_in_valid_reg),
        .in_ready     (core_in_ready_w),
        .in_last      (core_in_last_reg),
        .digest       (core_digest_w),
        .digest_bytes (core_digest_bytes_w),
        .digest_valid (core_digest_valid_w),
        .busy         (core_busy_w),
        .done         (core_done_w),
        .error        (core_error_w)
    );

    always @(posedge clk) begin
        if (rst_sync) begin
            state_reg          <= ST_IDLE;
            bytes_rem_reg      <= {LEN_W{1'b0}};
            beat_data_reg      <= 32'd0;
            beat_count_reg     <= 3'd0;
            byte_idx_reg       <= 3'd0;
            beat_valid_reg     <= 1'b0;
            beat_final_reg     <= 1'b0;
            core_start_reg     <= 1'b0;
            core_init_reg      <= 1'b0;
            core_finish_reg    <= 1'b0;
            core_in_data_reg   <= 8'd0;
            core_in_valid_reg  <= 1'b0;
            core_in_last_reg   <= 1'b0;
            digest             <= 384'd0;
            digest_valid       <= 1'b0;
            busy               <= 1'b0;
            done               <= 1'b0;
            error              <= 1'b0;
            status             <= `SHA384_STS_OK;
        end else begin
            core_start_reg  <= 1'b0;
            core_init_reg   <= 1'b0;
            core_finish_reg <= 1'b0;

            if (core_error_w && (state_reg != ST_IDLE) && (state_reg != ST_DONE) && (state_reg != ST_ERR)) begin
                state_reg <= ST_ERR;
                busy      <= 1'b0;
                error     <= 1'b1;
                done      <= 1'b1;
                status    <= `SHA384_STS_ERR_CORE;
            end else begin
                case (state_reg)
                    ST_IDLE: begin
                        busy              <= 1'b0;
                        done              <= 1'b0;
                        error             <= 1'b0;
                        status            <= `SHA384_STS_OK;
                        digest_valid      <= 1'b0;
                        beat_valid_reg    <= 1'b0;
                        core_in_valid_reg <= 1'b0;
                        core_in_last_reg  <= 1'b0;
                        core_in_data_reg  <= 8'd0;
                        if (start_valid) begin
                            busy          <= 1'b1;
                            bytes_rem_reg <= msg_len;
                            state_reg     <= ST_CORE_START;
                        end
                    end

                    ST_CORE_START: begin
                        core_start_reg <= 1'b1;
                        core_init_reg  <= 1'b1;
                        if (bytes_rem_reg == {LEN_W{1'b0}}) begin
                            state_reg <= ST_EMPTY_WAIT;
                        end else begin
                            state_reg <= ST_STREAM;
                        end
                    end

                    ST_EMPTY_WAIT: begin
                        if (core_in_ready_w) begin
                            core_finish_reg <= 1'b1;
                            state_reg       <= ST_WAIT_DIGEST;
                        end
                    end

                    ST_STREAM: begin
                        if (s_accept_w) begin
                            if (!beat_protocol_ok_w) begin
                                state_reg <= ST_ERR;
                                busy      <= 1'b0;
                                done      <= 1'b1;
                                error     <= 1'b1;
                                if (!keep_valid_w || (keep_count_w == 3'd0)) begin
                                    status <= `SHA384_STS_ERR_STREAM_KEEP;
                                end else begin
                                    status <= `SHA384_STS_ERR_STREAM_LAST;
                                end
                            end else begin
                                beat_data_reg  <= s_data;
                                beat_count_reg <= keep_count_w;
                                byte_idx_reg   <= 3'd0;
                                beat_valid_reg <= 1'b1;
                                beat_final_reg <= final_message_beat_w;
                                bytes_rem_reg  <= bytes_rem_reg - {{(LEN_W-3){1'b0}}, keep_count_w};
                                state_reg      <= ST_FEED;
                            end
                        end
                    end

                    ST_FEED: begin
                        if (!core_in_valid_reg && beat_valid_reg) begin
                            case (byte_idx_reg)
                                3'd0: core_in_data_reg <= beat_data_reg[31:24];
                                3'd1: core_in_data_reg <= beat_data_reg[23:16];
                                3'd2: core_in_data_reg <= beat_data_reg[15:8];
                                default: core_in_data_reg <= beat_data_reg[7:0];
                            endcase
                            core_in_last_reg  <= current_byte_last_w;
                            core_in_valid_reg <= 1'b1;
                        end else if (core_in_valid_reg && core_in_ready_w) begin
                            core_in_valid_reg <= 1'b0;
                            core_in_last_reg  <= 1'b0;
                            if (byte_idx_reg == (beat_count_reg - 3'd1)) begin
                                beat_valid_reg <= 1'b0;
                                byte_idx_reg   <= 3'd0;
                                if (beat_final_reg) begin
                                    state_reg <= ST_WAIT_DIGEST;
                                end else begin
                                    state_reg <= ST_STREAM;
                                end
                            end else begin
                                byte_idx_reg <= byte_idx_reg + 3'd1;
                            end
                        end
                    end

                    ST_WAIT_DIGEST: begin
                        if (core_digest_valid_w) begin
                            digest       <= core_digest_w;
                            digest_valid <= 1'b1;
                            busy         <= 1'b0;
                            done         <= 1'b1;
                            error        <= 1'b0;
                            status       <= `SHA384_STS_OK;
                            state_reg    <= ST_DONE;
                        end
                    end

                    ST_DONE: begin
                        busy <= 1'b0;
                        done <= 1'b1;
                        if (start_valid) begin
                            digest_valid      <= 1'b0;
                            done              <= 1'b0;
                            error             <= 1'b0;
                            status            <= `SHA384_STS_OK;
                            busy              <= 1'b1;
                            bytes_rem_reg     <= msg_len;
                            beat_valid_reg    <= 1'b0;
                            core_in_valid_reg <= 1'b0;
                            core_in_last_reg  <= 1'b0;
                            state_reg         <= ST_CORE_START;
                        end
                    end

                    ST_ERR: begin
                        busy <= 1'b0;
                        done <= 1'b1;
                        if (start_valid) begin
                            digest_valid      <= 1'b0;
                            done              <= 1'b0;
                            error             <= 1'b0;
                            status            <= `SHA384_STS_OK;
                            busy              <= 1'b1;
                            bytes_rem_reg     <= msg_len;
                            beat_valid_reg    <= 1'b0;
                            core_in_valid_reg <= 1'b0;
                            core_in_last_reg  <= 1'b0;
                            state_reg         <= ST_CORE_START;
                        end
                    end

                    default: begin
                        state_reg <= ST_ERR;
                        busy      <= 1'b0;
                        done      <= 1'b1;
                        error     <= 1'b1;
                        status    <= `SHA384_STS_ERR_PROTOCOL;
                    end
                endcase
            end
        end
    end
endmodule
