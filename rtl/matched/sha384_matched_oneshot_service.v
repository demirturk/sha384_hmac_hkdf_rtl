`timescale 1ns/1ps
`include "sha384_service_defs.vh"
`include "sha384_service_defs.vh"

module sha384_matched_oneshot_service #(
    parameter CONTEXT_COUNT = 2,
    parameter LEN_W = 32,
    parameter [7:0] ALGORITHM_ID = 8'h01
)(
    input  wire                 clk,
    input  wire                 rst_n,

    input  wire [7:0]           job_req_context_id,
    input  wire [7:0]           job_req_algorithm_id,
    input  wire [31:0]          job_req_domain,
    input  wire [31:0]          job_req_sequence,
    input  wire [31:0]          job_req_tag,
    input  wire [LEN_W-1:0]     job_req_msg_len,
    input  wire                 job_req_valid,
    output wire                 job_req_ready,

    input  wire [31:0]          msg_data,
    input  wire [3:0]           msg_keep,
    input  wire                 msg_last,
    input  wire                 msg_valid,
    output wire                 msg_ready,

    output wire [383:0]         result_digest,
    output wire [7:0]           result_status,
    output wire [7:0]           result_context_id,
    output wire [7:0]           result_algorithm_id,
    output wire [31:0]          result_domain,
    output wire [31:0]          result_sequence,
    output wire [31:0]          result_tag,
    output wire [LEN_W-1:0]     result_msg_len,
    output wire                 result_valid,
    input  wire                 result_ready,

    input  wire                 clear_req_valid,
    output wire                 clear_req_ready,

    output reg                  busy,
    output reg                  done,
    output reg                  error,
    output reg [31:0]           accepted_job_count,
    output reg [31:0]           accepted_message_beat_count,
    output reg [31:0]           accepted_message_byte_count,
    output reg [31:0]           accepted_result_count,
    output reg [31:0]           successful_job_count,
    output reg [31:0]           failed_job_count,
    output reg [31:0]           aborted_job_count
);
    localparam [2:0] IDLE           = 3'd0;
    localparam [2:0] SEND_START     = 3'd1;
    localparam [2:0] STREAM         = 3'd2;
    localparam [2:0] WAIT_DIGEST    = 3'd3;
    localparam [2:0] RESULT_PENDING = 3'd4;
    localparam [2:0] ERROR_HOLD     = 3'd5;

    reg [2:0] state_reg;

    reg [7:0]       context_id_reg;
    reg [7:0]       algorithm_id_reg;
    reg [31:0]      domain_reg;
    reg [31:0]      sequence_reg;
    reg [31:0]      tag_reg;
    reg [LEN_W-1:0] msg_len_reg;

    reg [383:0]     result_digest_reg;
    reg [7:0]       result_status_reg;
    reg [7:0]       result_context_id_reg;
    reg [7:0]       result_algorithm_id_reg;
    reg [31:0]      result_domain_reg;
    reg [31:0]      result_sequence_reg;
    reg [31:0]      result_tag_reg;
    reg [LEN_W-1:0] result_msg_len_reg;
    reg             completion_captured_reg;

    wire            donor_start_valid_w;
    wire            donor_start_ready_w;
    wire            donor_s_valid_w;
    wire            donor_s_ready_w;
    wire [383:0]    donor_digest_w;
    wire            donor_digest_valid_w;
    wire            donor_busy_w;
    wire            donor_done_w;
    wire            donor_error_w;
    wire [31:0]     donor_status_w;
    wire            clear_accept_w;
    wire            job_accept_w;
    wire            msg_accept_w;
    wire            result_accept_w;
    wire            donor_start_accept_w;
    wire            donor_rst_sync_w;
    wire [2:0]      msg_byte_count_w;

    assign clear_req_ready = rst_n;
    assign clear_accept_w = clear_req_valid && clear_req_ready;

    assign job_req_ready = rst_n &&
                           (state_reg == IDLE) &&
                           !clear_req_valid;
    assign job_accept_w = job_req_valid && job_req_ready;

    assign donor_start_valid_w = rst_n &&
                                 (state_reg == SEND_START) &&
                                 !clear_req_valid;
    assign donor_start_accept_w = donor_start_valid_w && donor_start_ready_w;

    assign donor_s_valid_w = rst_n &&
                             (state_reg == STREAM) &&
                             msg_valid &&
                             !clear_req_valid;
    assign msg_ready = rst_n &&
                       (state_reg == STREAM) &&
                       donor_s_ready_w &&
                       !clear_req_valid;
    assign msg_accept_w = msg_valid && msg_ready;

    assign result_valid = rst_n &&
                          (state_reg == RESULT_PENDING) &&
                          !clear_req_valid;
    assign result_accept_w = result_valid && result_ready;

    assign donor_rst_sync_w = !rst_n || clear_accept_w;

    assign msg_byte_count_w =
        (msg_keep == 4'b1111) ? 3'd4 :
        (msg_keep == 4'b0111) ? 3'd3 :
        (msg_keep == 4'b0011) ? 3'd2 :
        (msg_keep == 4'b0001) ? 3'd1 : 3'd0;

    assign result_digest = result_digest_reg;
    assign result_status = result_status_reg;
    assign result_context_id = result_context_id_reg;
    assign result_algorithm_id = result_algorithm_id_reg;
    assign result_domain = result_domain_reg;
    assign result_sequence = result_sequence_reg;
    assign result_tag = result_tag_reg;
    assign result_msg_len = result_msg_len_reg;

    sha384_matched_stream_u1_wrap #(
        .LEN_W (LEN_W)
    ) u_sha384_matched_stream_u1_wrap (
        .clk          (clk),
        .rst_sync     (donor_rst_sync_w),
        .start_valid  (donor_start_valid_w),
        .start_ready  (donor_start_ready_w),
        .msg_len      (msg_len_reg),
        .s_valid      (donor_s_valid_w),
        .s_ready      (donor_s_ready_w),
        .s_data       (msg_data),
        .s_keep       (msg_keep),
        .s_last       (msg_last),
        .digest       (donor_digest_w),
        .digest_valid (donor_digest_valid_w),
        .busy         (donor_busy_w),
        .done         (donor_done_w),
        .error        (donor_error_w),
        .status       (donor_status_w)
    );

    function [7:0] map_donor_status;
        input [31:0] donor_status;
        begin
            case (donor_status)
                `SHA384_STS_OK:
                    map_donor_status = `SHA384_STATUS_OK;
                `SHA384_STS_ERR_STREAM_KEEP:
                    map_donor_status = `SHA384_ERR_PROTOCOL;
                `SHA384_STS_ERR_STREAM_LAST:
                    map_donor_status = `SHA384_ERR_WRONG_LENGTH;
                `SHA384_STS_ERR_CORE:
                    map_donor_status = `SHA384_ERR_PROTOCOL;
                default:
                    map_donor_status = `SHA384_ERR_PROTOCOL;
            endcase
        end
    endfunction

    always @(posedge clk) begin
        if (!rst_n) begin
            state_reg                       <= IDLE;
            context_id_reg                  <= 8'd0;
            algorithm_id_reg                       <= 8'd0;
            domain_reg                       <= 32'd0;
            sequence_reg                  <= 32'd0;
            tag_reg                       <= 32'd0;
            msg_len_reg                     <= {LEN_W{1'b0}};
            result_digest_reg               <= 384'd0;
            result_status_reg               <= `SHA384_STATUS_OK;
            result_context_id_reg           <= 8'd0;
            result_algorithm_id_reg                <= 8'd0;
            result_domain_reg                <= 32'd0;
            result_sequence_reg           <= 32'd0;
            result_tag_reg                <= 32'd0;
            result_msg_len_reg              <= {LEN_W{1'b0}};
            completion_captured_reg          <= 1'b0;
            busy                            <= 1'b0;
            done                            <= 1'b0;
            error                           <= 1'b0;
            accepted_job_count              <= 32'd0;
            accepted_message_beat_count     <= 32'd0;
            accepted_message_byte_count     <= 32'd0;
            accepted_result_count           <= 32'd0;
            successful_job_count            <= 32'd0;
            failed_job_count                <= 32'd0;
            aborted_job_count               <= 32'd0;
        end else begin
            done <= 1'b0;

            if (clear_accept_w) begin
                if ((state_reg == SEND_START) ||
                    (state_reg == STREAM) ||
                    (state_reg == WAIT_DIGEST) ||
                    (state_reg == RESULT_PENDING)) begin
                    aborted_job_count <= aborted_job_count + 32'd1;
                end
                state_reg                     <= IDLE;
                context_id_reg                <= 8'd0;
                algorithm_id_reg                     <= 8'd0;
                domain_reg                     <= 32'd0;
                sequence_reg                <= 32'd0;
                tag_reg                     <= 32'd0;
                msg_len_reg                   <= {LEN_W{1'b0}};
                result_digest_reg             <= 384'd0;
                result_status_reg             <= `SHA384_STATUS_OK;
                result_context_id_reg         <= 8'd0;
                result_algorithm_id_reg              <= 8'd0;
                result_domain_reg              <= 32'd0;
                result_sequence_reg         <= 32'd0;
                result_tag_reg              <= 32'd0;
                result_msg_len_reg            <= {LEN_W{1'b0}};
                completion_captured_reg        <= 1'b0;
                busy                          <= 1'b0;
                error                         <= 1'b0;
            end else begin
                case (state_reg)
                    IDLE: begin
                        busy <= 1'b0;
                        completion_captured_reg <= 1'b0;
                        if (job_accept_w) begin
                            accepted_job_count <= accepted_job_count + 32'd1;
                            context_id_reg     <= job_req_context_id;
                            algorithm_id_reg          <= job_req_algorithm_id;
                            domain_reg          <= job_req_domain;
                            sequence_reg     <= job_req_sequence;
                            tag_reg          <= job_req_tag;
                            msg_len_reg        <= job_req_msg_len;
                            if (job_req_context_id >= CONTEXT_COUNT) begin
                                result_digest_reg     <= 384'd0;
                                result_status_reg     <= `SHA384_ERR_INVALID_CONTEXT;
                                result_context_id_reg <= job_req_context_id;
                                result_algorithm_id_reg      <= job_req_algorithm_id;
                                result_domain_reg      <= job_req_domain;
                                result_sequence_reg <= job_req_sequence;
                                result_tag_reg      <= job_req_tag;
                                result_msg_len_reg    <= job_req_msg_len;
                                error                 <= 1'b1;
                                state_reg             <= RESULT_PENDING;
                            end else if (job_req_algorithm_id != ALGORITHM_ID) begin
                                result_digest_reg     <= 384'd0;
                                result_status_reg     <= `SHA384_ERR_CAPABILITY;
                                result_context_id_reg <= job_req_context_id;
                                result_algorithm_id_reg      <= job_req_algorithm_id;
                                result_domain_reg      <= job_req_domain;
                                result_sequence_reg <= job_req_sequence;
                                result_tag_reg      <= job_req_tag;
                                result_msg_len_reg    <= job_req_msg_len;
                                error                 <= 1'b1;
                                state_reg             <= RESULT_PENDING;
                            end else begin
                                busy      <= 1'b1;
                                state_reg <= SEND_START;
                            end
                        end
                    end

                    SEND_START: begin
                        busy <= 1'b1;
                        if (donor_start_accept_w) begin
                            if (msg_len_reg == {LEN_W{1'b0}}) begin
                                state_reg <= WAIT_DIGEST;
                            end else begin
                                state_reg <= STREAM;
                            end
                        end
                    end

                    STREAM: begin
                        busy <= 1'b1;
                        if (msg_accept_w) begin
                            accepted_message_beat_count <=
                                accepted_message_beat_count + 32'd1;
                            accepted_message_byte_count <=
                                accepted_message_byte_count + {{29{1'b0}}, msg_byte_count_w};
                            if (msg_last) begin
                                state_reg <= WAIT_DIGEST;
                            end
                        end
                        if (donor_done_w && donor_error_w &&
                            !completion_captured_reg) begin
                            result_digest_reg     <= 384'd0;
                            result_status_reg     <= map_donor_status(donor_status_w);
                            result_context_id_reg <= context_id_reg;
                            result_algorithm_id_reg      <= algorithm_id_reg;
                            result_domain_reg      <= domain_reg;
                            result_sequence_reg <= sequence_reg;
                            result_tag_reg      <= tag_reg;
                            result_msg_len_reg    <= msg_len_reg;
                            completion_captured_reg <= 1'b1;
                            busy                  <= 1'b0;
                            error                 <= 1'b1;
                            state_reg             <= RESULT_PENDING;
                        end
                    end

                    WAIT_DIGEST: begin
                        busy <= 1'b1;
                        if (donor_done_w && donor_error_w &&
                            !completion_captured_reg) begin
                            result_digest_reg     <= 384'd0;
                            result_status_reg     <= map_donor_status(donor_status_w);
                            result_context_id_reg <= context_id_reg;
                            result_algorithm_id_reg      <= algorithm_id_reg;
                            result_domain_reg      <= domain_reg;
                            result_sequence_reg <= sequence_reg;
                            result_tag_reg      <= tag_reg;
                            result_msg_len_reg    <= msg_len_reg;
                            completion_captured_reg <= 1'b1;
                            busy                  <= 1'b0;
                            error                 <= 1'b1;
                            state_reg             <= RESULT_PENDING;
                        end else if (donor_digest_valid_w &&
                                     !completion_captured_reg) begin
                            result_digest_reg     <= donor_digest_w;
                            result_status_reg     <= `SHA384_STATUS_OK;
                            result_context_id_reg <= context_id_reg;
                            result_algorithm_id_reg      <= algorithm_id_reg;
                            result_domain_reg      <= domain_reg;
                            result_sequence_reg <= sequence_reg;
                            result_tag_reg      <= tag_reg;
                            result_msg_len_reg    <= msg_len_reg;
                            completion_captured_reg <= 1'b1;
                            busy                  <= 1'b0;
                            state_reg             <= RESULT_PENDING;
                        end
                    end

                    RESULT_PENDING: begin
                        busy <= 1'b0;
                        if (result_accept_w) begin
                            accepted_result_count <= accepted_result_count + 32'd1;
                            done <= 1'b1;
                            result_digest_reg <= 384'd0;
                            if (result_status_reg == `SHA384_STATUS_OK) begin
                                successful_job_count <= successful_job_count + 32'd1;
                                state_reg <= IDLE;
                            end else begin
                                failed_job_count <= failed_job_count + 32'd1;
                                state_reg <= ERROR_HOLD;
                            end
                        end
                    end

                    ERROR_HOLD: begin
                        busy <= 1'b0;
                        error <= 1'b1;
                    end

                    default: begin
                        busy  <= 1'b0;
                        error <= 1'b1;
                        state_reg <= ERROR_HOLD;
                    end
                endcase
            end
        end
    end
endmodule
