`timescale 1ns/1ps
`include "sha384_service_defs.vh"

module sha384_hmac_hkdf_matched_service #(
    parameter CONTEXT_COUNT = 4
) (
    input  wire         clk,
    input  wire         rst_n,

    input  wire         req_valid,
    output reg          req_ready,
    input  wire [1:0]   req_op_class,
    input  wire [5:0]   req_opcode,
    input  wire [7:0]   req_context_id,
    input  wire [31:0]  req_input_len,
    input  wire [31:0]  req_output_len,
    input  wire [31:0]  req_aux_len,
    input  wire [15:0]  req_flags,

    input  wire [127:0] s_axis_tdata,
    input  wire [15:0]  s_axis_tkeep,
    input  wire         s_axis_tvalid,
    output reg          s_axis_tready,
    input  wire         s_axis_tlast,

    output reg  [127:0] m_axis_tdata,
    output reg  [15:0]  m_axis_tkeep,
    output reg          m_axis_tvalid,
    input  wire         m_axis_tready,
    output reg          m_axis_tlast,

    output reg          rsp_valid,
    input  wire         rsp_ready,
    output reg  [2:0]   rsp_status,
    output reg  [7:0]   rsp_context_id,
    output reg  [31:0]  rsp_output_len,

    input  wire         abort_req,
    output reg          service_busy,
    output reg          service_quiescent,
    output reg          service_error
);

    localparam [3:0] ST_IDLE        = 4'd0;
    localparam [3:0] ST_LOAD        = 4'd1;
    localparam [3:0] ST_START       = 4'd2;
    localparam [3:0] ST_CONTEXT     = 4'd3;
    localparam [3:0] ST_INPUT       = 4'd4;
    localparam [3:0] ST_WAIT        = 4'd5;
    localparam [3:0] ST_OUTPUT      = 4'd6;
    localparam [3:0] ST_RSP         = 4'd7;
    localparam [3:0] ST_ERROR_HOLD  = 4'd8;
    localparam [3:0] ST_LOAD_VALIDATE = 4'd9;
    localparam [3:0] ST_LOAD_COMMIT   = 4'd10;

    localparam [2:0] RSP_SUCCESS     = 3'd0;
    localparam [2:0] RSP_UNSUPPORTED = 3'd1;
    localparam [2:0] RSP_MALFORMED   = 3'd2;
    localparam [2:0] RSP_ABORTED     = 3'd4;
    localparam [2:0] RSP_INTERNAL    = 3'd5;

    localparam [2:0] OP_NONE    = 3'd0;
    localparam [2:0] OP_LOAD    = 3'd1;
    localparam [2:0] OP_SHA     = 3'd2;
    localparam [2:0] OP_HMAC    = 3'd3;
    localparam [2:0] OP_EXTRACT = 3'd4;
    localparam [2:0] OP_EXPAND  = 3'd5;

    localparam [1:0] SHA_PHASE_DIRECT     = 2'd0;
    localparam [1:0] SHA_PHASE_HMAC_INNER = 2'd1;
    localparam [1:0] SHA_PHASE_HMAC_OUTER = 2'd2;

    reg [3:0] state_reg;
    reg [2:0] active_op_reg;
    reg [7:0] active_context_reg;
    reg [31:0] input_len_reg;
    reg [31:0] output_len_reg;
    reg [31:0] input_rem_reg;
    reg [31:0] output_sent_reg;
    reg [31:0] context_send_rem_reg;
    reg [7:0] active_context_len_reg;
    reg [6:0] context_send_index_reg;
    reg [6:0] load_index_reg;
    reg [127:0] load_stage_tdata_reg;
    reg [15:0]  load_stage_tkeep_reg;
    reg         load_stage_tlast_reg;
    reg [4:0]   load_commit_count_reg;
    reg         load_commit_last_reg;
    reg [2:0]   load_commit_bank_reg;
    reg [7:0]   load_commit_context_reg;
    reg [383:0] result_reg;
    reg [2:0] terminal_status_reg;

    reg [7:0] ctx0 [0:127];
    reg [7:0] ctx1 [0:127];
    reg [7:0] ctx2 [0:127];
    reg [7:0] ctx3 [0:127];
    reg [7:0] ctx_len0;
    reg [7:0] ctx_len1;
    reg [7:0] ctx_len2;
    reg [7:0] ctx_len3;
    reg       ctx_valid0;
    reg       ctx_valid1;
    reg       ctx_valid2;
    reg       ctx_valid3;

    reg [127:0] beat_data_reg;
    reg [15:0]  beat_keep_reg;
    reg [4:0]   beat_byte_count_reg;
    reg [4:0]   beat_word_rem_reg;
    reg [4:0]   beat_offset_reg;
    reg         beat_last_reg;
    reg         in_word_valid_reg;
    reg [31:0]  in_word_data_reg;
    reg [3:0]   in_word_keep_reg;
    reg         in_word_last_reg;
    reg         expand_counter_pending_reg;

    reg         ctx_word_valid_reg;
    reg [31:0]  ctx_word_data_reg;
    reg [3:0]   ctx_word_keep_reg;
    reg         ctx_word_last_reg;
    reg [1:0]   sha_phase_reg;
    reg [6:0]   hmac_pad_index_reg;
    reg [6:0]   hmac_digest_index_reg;
    reg         hmac_outer_digest_reg;
    reg [383:0] hmac_inner_digest_reg;

    reg         clear_pulse_reg;
    integer i;

    wire selected_ready_w;
    wire in_word_accept_w;
    wire ctx_word_accept_w;
    wire service_result_valid_w;
    wire [383:0] service_result_data_w;
    wire [7:0] service_result_status_w;
    wire [31:0] sha_job_msg_len_w;
    wire [31:0] sha_msg_data_w;
    wire [3:0] sha_msg_keep_w;
    wire sha_msg_last_w;
    wire sha_msg_valid_w;

    wire sha_job_ready_w;
    wire sha_msg_ready_w;
    wire [383:0] sha_result_digest_w;
    wire [7:0] sha_result_status_w;
    wire sha_result_valid_w;
    wire sha_clear_ready_w;
    wire sha_busy_w;
    wire sha_done_w;
    wire sha_error_w;
    wire [31:0] sha_unused0;
    wire [31:0] sha_unused1;
    wire [31:0] sha_unused2;
    wire [31:0] sha_unused3;
    wire [31:0] sha_unused4;
    wire [31:0] sha_unused5;
    wire [31:0] sha_unused6;

    wire hmac_job_ready_w;
    wire hmac_key_ready_w;
    wire hmac_msg_ready_w;
    wire [383:0] hmac_result_digest_w;
    wire [7:0] hmac_result_status_w;
    wire hmac_result_valid_w;
    wire hmac_clear_ready_w;
    wire hmac_busy_w;
    wire hmac_done_w;
    wire hmac_error_w;
    wire [31:0] hmac_unused0;
    wire [31:0] hmac_unused1;
    wire [31:0] hmac_unused2;
    wire [31:0] hmac_unused3;
    wire [31:0] hmac_unused4;
    wire [31:0] hmac_unused5;
    wire [31:0] hmac_unused6;
    wire [31:0] hmac_unused7;
    wire [31:0] hmac_unused8;
    wire [31:0] hmac_unused9;
    wire [31:0] hmac_unused10;
    wire [31:0] hmac_unused11;

    wire extract_job_ready_w;
    wire extract_salt_ready_w;
    wire extract_ikm_ready_w;
    wire [383:0] extract_result_prk_w;
    wire [7:0] extract_result_status_w;
    wire extract_result_valid_w;
    wire extract_clear_ready_w;
    wire extract_busy_w;
    wire extract_done_w;
    wire extract_error_w;
    wire [31:0] extract_unused0;
    wire [31:0] extract_unused1;
    wire [31:0] extract_unused2;
    wire [31:0] extract_unused3;
    wire [31:0] extract_unused4;
    wire [31:0] extract_unused5;
    wire [31:0] extract_unused6;
    wire [31:0] extract_unused7;
    wire [31:0] extract_unused8;
    wire [31:0] extract_unused9;
    wire [31:0] extract_unused10;
    wire [31:0] extract_unused11;

    wire expand_job_ready_w;
    wire expand_prk_ready_w;
    wire expand_info_ready_w;
    wire [383:0] expand_result_okm_w;
    wire [7:0] expand_result_status_w;
    wire expand_result_valid_w;
    wire expand_clear_ready_w;
    wire expand_busy_w;
    wire expand_done_w;
    wire expand_error_w;
    wire [31:0] expand_unused0;
    wire [31:0] expand_unused1;
    wire [31:0] expand_unused2;
    wire [31:0] expand_unused3;
    wire [31:0] expand_unused4;
    wire [31:0] expand_unused5;
    wire [31:0] expand_unused6;
    wire [31:0] expand_unused7;
    wire [31:0] expand_unused8;
    wire [31:0] expand_unused9;
    wire [31:0] expand_unused10;
    wire [31:0] expand_unused11;

    function [4:0] keep_count16;
        input [15:0] keep_value;
        begin
            case (keep_value)
                16'h0001: keep_count16 = 5'd1;
                16'h0003: keep_count16 = 5'd2;
                16'h0007: keep_count16 = 5'd3;
                16'h000f: keep_count16 = 5'd4;
                16'h001f: keep_count16 = 5'd5;
                16'h003f: keep_count16 = 5'd6;
                16'h007f: keep_count16 = 5'd7;
                16'h00ff: keep_count16 = 5'd8;
                16'h01ff: keep_count16 = 5'd9;
                16'h03ff: keep_count16 = 5'd10;
                16'h07ff: keep_count16 = 5'd11;
                16'h0fff: keep_count16 = 5'd12;
                16'h1fff: keep_count16 = 5'd13;
                16'h3fff: keep_count16 = 5'd14;
                16'h7fff: keep_count16 = 5'd15;
                16'hffff: keep_count16 = 5'd16;
                default:  keep_count16 = 5'd0;
            endcase
        end
    endfunction

    function [15:0] keep_for_len16;
        input [31:0] len_value;
        begin
            if (len_value >= 32'd16) keep_for_len16 = 16'hffff;
            else begin
                case (len_value[3:0])
                    4'd1: keep_for_len16 = 16'h0001;
                    4'd2: keep_for_len16 = 16'h0003;
                    4'd3: keep_for_len16 = 16'h0007;
                    4'd4: keep_for_len16 = 16'h000f;
                    4'd5: keep_for_len16 = 16'h001f;
                    4'd6: keep_for_len16 = 16'h003f;
                    4'd7: keep_for_len16 = 16'h007f;
                    4'd8: keep_for_len16 = 16'h00ff;
                    4'd9: keep_for_len16 = 16'h01ff;
                    4'd10: keep_for_len16 = 16'h03ff;
                    4'd11: keep_for_len16 = 16'h07ff;
                    4'd12: keep_for_len16 = 16'h0fff;
                    4'd13: keep_for_len16 = 16'h1fff;
                    4'd14: keep_for_len16 = 16'h3fff;
                    4'd15: keep_for_len16 = 16'h7fff;
                    default: keep_for_len16 = 16'h0000;
                endcase
            end
        end
    endfunction

    function [127:0] mask_for_keep16;
        input [15:0] keep_value;
        begin
            mask_for_keep16 = {{8{keep_value[15]}}, {8{keep_value[14]}},
                               {8{keep_value[13]}}, {8{keep_value[12]}},
                               {8{keep_value[11]}}, {8{keep_value[10]}},
                               {8{keep_value[9]}}, {8{keep_value[8]}},
                               {8{keep_value[7]}}, {8{keep_value[6]}},
                               {8{keep_value[5]}}, {8{keep_value[4]}},
                               {8{keep_value[3]}}, {8{keep_value[2]}},
                               {8{keep_value[1]}}, {8{keep_value[0]}}};
        end
    endfunction

    function [7:0] context_len;
        input [7:0] context_id;
        begin
            case (context_id[1:0])
                2'd0: context_len = ctx_valid0 ? ctx_len0 : 8'd0;
                2'd1: context_len = ctx_valid1 ? ctx_len1 : 8'd0;
                2'd2: context_len = ctx_valid2 ? ctx_len2 : 8'd0;
                default: context_len = ctx_valid3 ? ctx_len3 : 8'd0;
            endcase
        end
    endfunction

    function context_valid;
        input [7:0] context_id;
        begin
            if (context_id >= CONTEXT_COUNT[7:0]) context_valid = 1'b0;
            else begin
                case (context_id[1:0])
                    2'd0: context_valid = ctx_valid0;
                    2'd1: context_valid = ctx_valid1;
                    2'd2: context_valid = ctx_valid2;
                    default: context_valid = ctx_valid3;
                endcase
            end
        end
    endfunction

    function [7:0] context_byte;
        input [7:0] context_id;
        input [6:0] byte_index;
        begin
            case (context_id[1:0])
                2'd0: context_byte = ctx0[byte_index];
                2'd1: context_byte = ctx1[byte_index];
                2'd2: context_byte = ctx2[byte_index];
                default: context_byte = ctx3[byte_index];
            endcase
        end
    endfunction

    function [7:0] beat_byte;
        input [127:0] beat;
        input [4:0] byte_index;
        begin
            case (byte_index)
                5'd0: beat_byte = beat[7:0];
                5'd1: beat_byte = beat[15:8];
                5'd2: beat_byte = beat[23:16];
                5'd3: beat_byte = beat[31:24];
                5'd4: beat_byte = beat[39:32];
                5'd5: beat_byte = beat[47:40];
                5'd6: beat_byte = beat[55:48];
                5'd7: beat_byte = beat[63:56];
                5'd8: beat_byte = beat[71:64];
                5'd9: beat_byte = beat[79:72];
                5'd10: beat_byte = beat[87:80];
                5'd11: beat_byte = beat[95:88];
                5'd12: beat_byte = beat[103:96];
                5'd13: beat_byte = beat[111:104];
                5'd14: beat_byte = beat[119:112];
                default: beat_byte = beat[127:120];
            endcase
        end
    endfunction

    function [7:0] result_byte;
        input [383:0] value;
        input [5:0] byte_index;
        begin
            case (byte_index)
                6'd0: result_byte = value[383:376];
                6'd1: result_byte = value[375:368];
                6'd2: result_byte = value[367:360];
                6'd3: result_byte = value[359:352];
                6'd4: result_byte = value[351:344];
                6'd5: result_byte = value[343:336];
                6'd6: result_byte = value[335:328];
                6'd7: result_byte = value[327:320];
                6'd8: result_byte = value[319:312];
                6'd9: result_byte = value[311:304];
                6'd10: result_byte = value[303:296];
                6'd11: result_byte = value[295:288];
                6'd12: result_byte = value[287:280];
                6'd13: result_byte = value[279:272];
                6'd14: result_byte = value[271:264];
                6'd15: result_byte = value[263:256];
                6'd16: result_byte = value[255:248];
                6'd17: result_byte = value[247:240];
                6'd18: result_byte = value[239:232];
                6'd19: result_byte = value[231:224];
                6'd20: result_byte = value[223:216];
                6'd21: result_byte = value[215:208];
                6'd22: result_byte = value[207:200];
                6'd23: result_byte = value[199:192];
                6'd24: result_byte = value[191:184];
                6'd25: result_byte = value[183:176];
                6'd26: result_byte = value[175:168];
                6'd27: result_byte = value[167:160];
                6'd28: result_byte = value[159:152];
                6'd29: result_byte = value[151:144];
                6'd30: result_byte = value[143:136];
                6'd31: result_byte = value[135:128];
                6'd32: result_byte = value[127:120];
                6'd33: result_byte = value[119:112];
                6'd34: result_byte = value[111:104];
                6'd35: result_byte = value[103:96];
                6'd36: result_byte = value[95:88];
                6'd37: result_byte = value[87:80];
                6'd38: result_byte = value[79:72];
                6'd39: result_byte = value[71:64];
                6'd40: result_byte = value[63:56];
                6'd41: result_byte = value[55:48];
                6'd42: result_byte = value[47:40];
                6'd43: result_byte = value[39:32];
                6'd44: result_byte = value[31:24];
                6'd45: result_byte = value[23:16];
                6'd46: result_byte = value[15:8];
                default: result_byte = value[7:0];
            endcase
        end
    endfunction

    function [2:0] map_status;
        input [7:0] status_value;
        begin
            case (status_value)
                `SHA384_STATUS_OK: map_status = RSP_SUCCESS;
                `SHA384_ERR_CAPABILITY: map_status = RSP_UNSUPPORTED;
                `SHA384_ERR_INVALID_CONTEXT: map_status = RSP_UNSUPPORTED;
                `SHA384_ERR_UNSUPPORTED_OP: map_status = RSP_UNSUPPORTED;
                `SHA384_ERR_WRONG_LENGTH: map_status = RSP_MALFORMED;
                `SHA384_ERR_PROTOCOL: map_status = RSP_MALFORMED;
                `SHA384_ERR_ABORTED: map_status = RSP_ABORTED;
                default: map_status = RSP_INTERNAL;
            endcase
        end
    endfunction

    function [31:0] pack_ctx_word;
        input [7:0] context_id;
        input [6:0] byte_index;
        begin
            pack_ctx_word = {context_byte(context_id, byte_index),
                             (byte_index + 7'd1 < context_len(context_id)) ? context_byte(context_id, byte_index + 7'd1) : 8'd0,
                             (byte_index + 7'd2 < context_len(context_id)) ? context_byte(context_id, byte_index + 7'd2) : 8'd0,
                             (byte_index + 7'd3 < context_len(context_id)) ? context_byte(context_id, byte_index + 7'd3) : 8'd0};
        end
    endfunction

    function [7:0] hmac_pad_byte;
        input [7:0] context_id;
        input [6:0] byte_index;
        input [7:0] pad_value;
        begin
            if (byte_index < context_len(context_id))
                hmac_pad_byte = context_byte(context_id, byte_index) ^ pad_value;
            else
                hmac_pad_byte = pad_value;
        end
    endfunction

    function [31:0] hmac_pad_word;
        input [7:0] context_id;
        input [6:0] byte_index;
        input [7:0] pad_value;
        begin
            hmac_pad_word = {hmac_pad_byte(context_id, byte_index, pad_value),
                             hmac_pad_byte(context_id, byte_index + 7'd1, pad_value),
                             hmac_pad_byte(context_id, byte_index + 7'd2, pad_value),
                             hmac_pad_byte(context_id, byte_index + 7'd3, pad_value)};
        end
    endfunction

    function [31:0] digest_word;
        input [383:0] digest_value;
        input [6:0] byte_index;
        begin
            digest_word = {result_byte(digest_value, byte_index[5:0]),
                           result_byte(digest_value, byte_index[5:0] + 6'd1),
                           result_byte(digest_value, byte_index[5:0] + 6'd2),
                           result_byte(digest_value, byte_index[5:0] + 6'd3)};
        end
    endfunction

    function [3:0] keep4_for_remaining;
        input [31:0] rem_value;
        begin
            if (rem_value >= 32'd4) keep4_for_remaining = 4'b1111;
            else begin
                case (rem_value[1:0])
                    2'd1: keep4_for_remaining = 4'b0001;
                    2'd2: keep4_for_remaining = 4'b0011;
                    2'd3: keep4_for_remaining = 4'b0111;
                    default: keep4_for_remaining = 4'b0000;
                endcase
            end
        end
    endfunction

    function [2:0] count4_for_remaining;
        input [31:0] rem_value;
        begin
            if (rem_value >= 32'd4) count4_for_remaining = 3'd4;
            else begin
                case (rem_value[1:0])
                    2'd1: count4_for_remaining = 3'd1;
                    2'd2: count4_for_remaining = 3'd2;
                    2'd3: count4_for_remaining = 3'd3;
                    default: count4_for_remaining = 3'd0;
                endcase
            end
        end
    endfunction

    assign selected_ready_w = sha_msg_ready_w;
    assign in_word_accept_w = in_word_valid_reg && selected_ready_w;
    assign ctx_word_accept_w = ctx_word_valid_reg && sha_msg_ready_w;

    assign service_result_valid_w = sha_result_valid_w &&
        ((sha_phase_reg == SHA_PHASE_DIRECT) ||
         (sha_phase_reg == SHA_PHASE_HMAC_OUTER));
    assign service_result_data_w = sha_result_digest_w;
    assign service_result_status_w = sha_result_status_w;

    assign sha_job_msg_len_w =
        (sha_phase_reg == SHA_PHASE_HMAC_INNER) ?
            (32'd128 + input_len_reg + ((active_op_reg == OP_EXPAND) ? 32'd1 : 32'd0)) :
        (sha_phase_reg == SHA_PHASE_HMAC_OUTER) ? 32'd176 :
        input_len_reg;

    assign sha_msg_data_w = (state_reg == ST_CONTEXT) ? ctx_word_data_reg : in_word_data_reg;
    assign sha_msg_keep_w = (state_reg == ST_CONTEXT) ? ctx_word_keep_reg : in_word_keep_reg;
    assign sha_msg_last_w = (state_reg == ST_CONTEXT) ? ctx_word_last_reg : in_word_last_reg;
    assign sha_msg_valid_w = ((state_reg == ST_CONTEXT) && ctx_word_valid_reg) ||
                             ((state_reg == ST_INPUT) && in_word_valid_reg);

    sha384_matched_oneshot_service #(.CONTEXT_COUNT(CONTEXT_COUNT), .LEN_W(32)) u_sha (
        .clk(clk), .rst_n(rst_n),
        .job_req_context_id(active_context_reg), .job_req_algorithm_id(8'h01),
        .job_req_domain(32'd0), .job_req_sequence(32'd0), .job_req_tag(32'd1),
        .job_req_msg_len(sha_job_msg_len_w),
        .job_req_valid(state_reg == ST_START),
        .job_req_ready(sha_job_ready_w),
        .msg_data(sha_msg_data_w), .msg_keep(sha_msg_keep_w), .msg_last(sha_msg_last_w),
        .msg_valid(sha_msg_valid_w),
        .msg_ready(sha_msg_ready_w),
        .result_digest(sha_result_digest_w), .result_status(sha_result_status_w),
        .result_context_id(), .result_algorithm_id(), .result_domain(), .result_sequence(),
        .result_tag(), .result_msg_len(), .result_valid(sha_result_valid_w),
        .result_ready(state_reg == ST_WAIT),
        .clear_req_valid(clear_pulse_reg), .clear_req_ready(sha_clear_ready_w),
        .busy(sha_busy_w), .done(sha_done_w), .error(sha_error_w),
        .accepted_job_count(sha_unused0), .accepted_message_beat_count(sha_unused1),
        .accepted_message_byte_count(sha_unused2), .accepted_result_count(sha_unused3),
        .successful_job_count(sha_unused4), .failed_job_count(sha_unused5),
        .aborted_job_count(sha_unused6)
    );
    task zero_contexts;
        begin
            for (i = 0; i < 128; i = i + 1) begin
                ctx0[i] <= 8'd0;
                ctx1[i] <= 8'd0;
                ctx2[i] <= 8'd0;
                ctx3[i] <= 8'd0;
            end
            ctx_len0 <= 8'd0;
            ctx_len1 <= 8'd0;
            ctx_len2 <= 8'd0;
            ctx_len3 <= 8'd0;
            ctx_valid0 <= 1'b0;
            ctx_valid1 <= 1'b0;
            ctx_valid2 <= 1'b0;
            ctx_valid3 <= 1'b0;
        end
    endtask

    task clear_context_slot;
        input [7:0] context_id;
        begin
            case (context_id[1:0])
                2'd0: begin for (i = 0; i < 128; i = i + 1) ctx0[i] <= 8'd0; ctx_len0 <= 8'd0; ctx_valid0 <= 1'b0; end
                2'd1: begin for (i = 0; i < 128; i = i + 1) ctx1[i] <= 8'd0; ctx_len1 <= 8'd0; ctx_valid1 <= 1'b0; end
                2'd2: begin for (i = 0; i < 128; i = i + 1) ctx2[i] <= 8'd0; ctx_len2 <= 8'd0; ctx_valid2 <= 1'b0; end
                default: begin for (i = 0; i < 128; i = i + 1) ctx3[i] <= 8'd0; ctx_len3 <= 8'd0; ctx_valid3 <= 1'b0; end
            endcase
        end
    endtask

    task write_context_byte;
        input [7:0] context_id;
        input [6:0] byte_index;
        input [7:0] byte_value;
        begin
            case (context_id[1:0])
                2'd0: ctx0[byte_index] <= byte_value;
                2'd1: ctx1[byte_index] <= byte_value;
                2'd2: ctx2[byte_index] <= byte_value;
                default: ctx3[byte_index] <= byte_value;
            endcase
        end
    endtask

    task finish_context_load;
        input [7:0] context_id;
        input [31:0] len_value;
        begin
            case (context_id[1:0])
                2'd0: begin ctx_len0 <= len_value[7:0]; ctx_valid0 <= 1'b1; end
                2'd1: begin ctx_len1 <= len_value[7:0]; ctx_valid1 <= 1'b1; end
                2'd2: begin ctx_len2 <= len_value[7:0]; ctx_valid2 <= 1'b1; end
                default: begin ctx_len3 <= len_value[7:0]; ctx_valid3 <= 1'b1; end
            endcase
        end
    endtask

    task set_output_beat;
        begin
            m_axis_tdata <= {result_byte(result_reg, output_sent_reg[5:0] + 6'd15),
                             result_byte(result_reg, output_sent_reg[5:0] + 6'd14),
                             result_byte(result_reg, output_sent_reg[5:0] + 6'd13),
                             result_byte(result_reg, output_sent_reg[5:0] + 6'd12),
                             result_byte(result_reg, output_sent_reg[5:0] + 6'd11),
                             result_byte(result_reg, output_sent_reg[5:0] + 6'd10),
                             result_byte(result_reg, output_sent_reg[5:0] + 6'd9),
                             result_byte(result_reg, output_sent_reg[5:0] + 6'd8),
                             result_byte(result_reg, output_sent_reg[5:0] + 6'd7),
                             result_byte(result_reg, output_sent_reg[5:0] + 6'd6),
                             result_byte(result_reg, output_sent_reg[5:0] + 6'd5),
                             result_byte(result_reg, output_sent_reg[5:0] + 6'd4),
                             result_byte(result_reg, output_sent_reg[5:0] + 6'd3),
                             result_byte(result_reg, output_sent_reg[5:0] + 6'd2),
                             result_byte(result_reg, output_sent_reg[5:0] + 6'd1),
                             result_byte(result_reg, output_sent_reg[5:0])};
            m_axis_tkeep <= keep_for_len16(output_len_reg - output_sent_reg);
            m_axis_tlast <= ((output_len_reg - output_sent_reg) <= 32'd16);
            m_axis_tvalid <= 1'b1;
        end
    endtask

    always @(posedge clk) begin
        if (!rst_n) begin
            state_reg <= ST_IDLE;
            active_op_reg <= OP_NONE;
            active_context_reg <= 8'd0;
            input_len_reg <= 32'd0;
            output_len_reg <= 32'd0;
            input_rem_reg <= 32'd0;
            output_sent_reg <= 32'd0;
            context_send_rem_reg <= 32'd0;
            active_context_len_reg <= 8'd0;
            context_send_index_reg <= 7'd0;
            load_index_reg <= 7'd0;
            load_stage_tdata_reg <= 128'd0;
            load_stage_tkeep_reg <= 16'd0;
            load_stage_tlast_reg <= 1'b0;
            load_commit_count_reg <= 5'd0;
            load_commit_last_reg <= 1'b0;
            load_commit_bank_reg <= 3'd0;
            load_commit_context_reg <= 8'd0;
            result_reg <= 384'd0;
            terminal_status_reg <= RSP_SUCCESS;
            beat_data_reg <= 128'd0;
            beat_keep_reg <= 16'd0;
            beat_byte_count_reg <= 5'd0;
            beat_word_rem_reg <= 5'd0;
            beat_offset_reg <= 5'd0;
            beat_last_reg <= 1'b0;
            in_word_valid_reg <= 1'b0;
            in_word_data_reg <= 32'd0;
            in_word_keep_reg <= 4'd0;
            in_word_last_reg <= 1'b0;
            ctx_word_valid_reg <= 1'b0;
            ctx_word_data_reg <= 32'd0;
            ctx_word_keep_reg <= 4'd0;
            ctx_word_last_reg <= 1'b0;
            sha_phase_reg <= SHA_PHASE_DIRECT;
            hmac_pad_index_reg <= 7'd0;
            hmac_digest_index_reg <= 7'd0;
            hmac_outer_digest_reg <= 1'b0;
            hmac_inner_digest_reg <= 384'd0;
            clear_pulse_reg <= 1'b0;
            req_ready <= 1'b0;
            s_axis_tready <= 1'b0;
            m_axis_tdata <= 128'd0;
            m_axis_tkeep <= 16'd0;
            m_axis_tvalid <= 1'b0;
            m_axis_tlast <= 1'b0;
            rsp_valid <= 1'b0;
            rsp_status <= RSP_SUCCESS;
            rsp_context_id <= 8'd0;
            rsp_output_len <= 32'd0;
            service_busy <= 1'b0;
            service_quiescent <= 1'b0;
            service_error <= 1'b0;
            expand_counter_pending_reg <= 1'b0;
            zero_contexts;
        end else begin
            clear_pulse_reg <= 1'b0;

            if (abort_req && (state_reg != ST_RSP)) begin
                clear_pulse_reg <= 1'b1;
                zero_contexts;
                req_ready <= 1'b0;
                s_axis_tready <= 1'b0;
                m_axis_tvalid <= 1'b0;
                in_word_valid_reg <= 1'b0;
                ctx_word_valid_reg <= 1'b0;
                expand_counter_pending_reg <= 1'b0;
                hmac_outer_digest_reg <= 1'b0;
                load_stage_tdata_reg <= 128'd0;
                load_stage_tkeep_reg <= 16'd0;
                load_stage_tlast_reg <= 1'b0;
                load_commit_count_reg <= 5'd0;
                load_commit_last_reg <= 1'b0;
                load_commit_bank_reg <= 3'd0;
                load_commit_context_reg <= 8'd0;
                if (state_reg == ST_IDLE) begin
                    service_busy <= 1'b0;
                    service_quiescent <= 1'b1;
                end else begin
                    terminal_status_reg <= RSP_ABORTED;
                    rsp_status <= RSP_ABORTED;
                    rsp_context_id <= active_context_reg;
                    rsp_output_len <= 32'd0;
                    rsp_valid <= 1'b1;
                    service_busy <= 1'b1;
                    service_quiescent <= 1'b0;
                    state_reg <= ST_RSP;
                end
            end else begin
                case (state_reg)
                    ST_IDLE: begin
                        req_ready <= !abort_req;
                        s_axis_tready <= 1'b0;
                        m_axis_tvalid <= 1'b0;
                        rsp_valid <= 1'b0;
                        service_busy <= 1'b0;
                        service_quiescent <= abort_req;
                        in_word_valid_reg <= 1'b0;
                        ctx_word_valid_reg <= 1'b0;
                        expand_counter_pending_reg <= 1'b0;
                        hmac_outer_digest_reg <= 1'b0;
                        load_stage_tdata_reg <= 128'd0;
                        load_stage_tkeep_reg <= 16'd0;
                        load_stage_tlast_reg <= 1'b0;
                        load_commit_count_reg <= 5'd0;
                        load_commit_last_reg <= 1'b0;
                        load_commit_bank_reg <= 3'd0;
                        load_commit_context_reg <= 8'd0;
                        if (req_valid && req_ready) begin
                            req_ready <= 1'b0;
                            service_busy <= 1'b1;
                            service_quiescent <= 1'b0;
                            active_context_reg <= req_context_id;
                            active_context_len_reg <= context_len(req_context_id);
                            input_len_reg <= req_input_len;
                            output_len_reg <= req_output_len;
                            input_rem_reg <= req_input_len;
                            output_sent_reg <= 32'd0;
                            rsp_context_id <= req_context_id;
                            rsp_output_len <= 32'd0;
                            terminal_status_reg <= RSP_SUCCESS;
                            if ((req_aux_len != 32'd0) || (req_flags != 16'd0) ||
                                (req_context_id >= CONTEXT_COUNT[7:0])) begin
                                terminal_status_reg <= RSP_UNSUPPORTED;
                                rsp_status <= RSP_UNSUPPORTED;
                                rsp_valid <= 1'b1;
                                state_reg <= ST_RSP;
                            end else if ((req_op_class == `SHA384_CLASS_CONTEXT) && (req_opcode == `SHA384_OP_CONTEXT_LOAD)) begin
                                active_op_reg <= OP_LOAD;
                                if ((req_input_len > 32'd128) || (req_output_len != 32'd0)) begin
                                    terminal_status_reg <= RSP_MALFORMED;
                                    rsp_status <= RSP_MALFORMED;
                                    rsp_valid <= 1'b1;
                                    service_error <= 1'b1;
                                    state_reg <= ST_RSP;
                                end else begin
                                    clear_context_slot(req_context_id);
                                    load_index_reg <= 7'd0;
                                    if (req_input_len == 32'd0) begin
                                        finish_context_load(req_context_id, req_input_len);
                                        rsp_status <= RSP_SUCCESS;
                                        rsp_valid <= 1'b1;
                                        state_reg <= ST_RSP;
                                    end else begin
                                        s_axis_tready <= 1'b1;
                                        state_reg <= ST_LOAD;
                                    end
                                end
                            end else if ((req_op_class == `SHA384_CLASS_CONTEXT) && (req_opcode == `SHA384_OP_CONTEXT_CLEAR)) begin
                                clear_context_slot(req_context_id);
                                clear_pulse_reg <= 1'b1;
                                rsp_status <= RSP_SUCCESS;
                                rsp_valid <= 1'b1;
                                state_reg <= ST_RSP;
                            end else if ((req_op_class == `SHA384_CLASS_CRYPTO) && (req_opcode == `SHA384_OP_HASH)) begin
                                active_op_reg <= OP_SHA;
                                sha_phase_reg <= SHA_PHASE_DIRECT;
                                if (req_output_len != 32'd48) begin
                                    rsp_status <= RSP_UNSUPPORTED;
                                    rsp_valid <= 1'b1;
                                    state_reg <= ST_RSP;
                                end else state_reg <= ST_START;
                            end else if ((req_op_class == `SHA384_CLASS_CRYPTO) && (req_opcode == `SHA384_OP_HMAC)) begin
                                active_op_reg <= OP_HMAC;
                                sha_phase_reg <= SHA_PHASE_HMAC_INNER;
                                if ((req_output_len != 32'd48) || !context_valid(req_context_id)) begin
                                    rsp_status <= RSP_UNSUPPORTED;
                                    rsp_valid <= 1'b1;
                                    state_reg <= ST_RSP;
                                end else begin
                                    active_context_len_reg <= context_len(req_context_id);
                                    hmac_pad_index_reg <= 7'd0;
                                    hmac_outer_digest_reg <= 1'b0;
                                    state_reg <= ST_START;
                                end
                            end else if ((req_op_class == `SHA384_CLASS_CRYPTO) && (req_opcode == `SHA384_OP_HKDF_EXTRACT)) begin
                                active_op_reg <= OP_EXTRACT;
                                sha_phase_reg <= SHA_PHASE_HMAC_INNER;
                                if ((req_output_len != 32'd48) || !context_valid(req_context_id)) begin
                                    rsp_status <= RSP_UNSUPPORTED;
                                    rsp_valid <= 1'b1;
                                    state_reg <= ST_RSP;
                                end else begin
                                    active_context_len_reg <= context_len(req_context_id);
                                    hmac_pad_index_reg <= 7'd0;
                                    hmac_outer_digest_reg <= 1'b0;
                                    state_reg <= ST_START;
                                end
                            end else if ((req_op_class == `SHA384_CLASS_CRYPTO) && (req_opcode == `SHA384_OP_HKDF_EXPAND_BLOCK)) begin
                                active_op_reg <= OP_EXPAND;
                                sha_phase_reg <= SHA_PHASE_HMAC_INNER;
                                if ((req_output_len == 32'd0) || (req_output_len > 32'd48) ||
                                    !context_valid(req_context_id) ||
                                    (context_len(req_context_id) != 8'd48) ||
                                    (req_input_len > 32'd80)) begin
                                    rsp_status <= RSP_UNSUPPORTED;
                                    rsp_valid <= 1'b1;
                                    state_reg <= ST_RSP;
                                end else begin
                                    active_context_len_reg <= context_len(req_context_id);
                                    hmac_pad_index_reg <= 7'd0;
                                    hmac_outer_digest_reg <= 1'b0;
                                    state_reg <= ST_START;
                                end
                            end else begin
                                rsp_status <= RSP_UNSUPPORTED;
                                rsp_valid <= 1'b1;
                                state_reg <= ST_RSP;
                            end
                        end
                    end

                    ST_LOAD: begin
                        service_busy <= 1'b1;
                        if (s_axis_tvalid && s_axis_tready) begin
                            load_stage_tdata_reg <= s_axis_tdata;
                            load_stage_tkeep_reg <= s_axis_tkeep;
                            load_stage_tlast_reg <= s_axis_tlast;
                            s_axis_tready <= 1'b0;
                            state_reg <= ST_LOAD_VALIDATE;
                        end
                    end

                    ST_LOAD_VALIDATE: begin
                        service_busy <= 1'b1;
                        if ((keep_count16(load_stage_tkeep_reg) == 5'd0) ||
                            ((load_stage_tdata_reg & ~mask_for_keep16(load_stage_tkeep_reg)) != 128'd0) ||
                            (load_stage_tkeep_reg != keep_for_len16(input_rem_reg)) ||
                            (load_stage_tlast_reg != (input_rem_reg <= 32'd16))) begin
                            load_stage_tdata_reg <= 128'd0;
                            load_stage_tkeep_reg <= 16'd0;
                            load_stage_tlast_reg <= 1'b0;
                            load_commit_count_reg <= 5'd0;
                            load_commit_last_reg <= 1'b0;
                            load_commit_bank_reg <= 3'd0;
                            load_commit_context_reg <= 8'd0;
                            rsp_status <= RSP_MALFORMED;
                            rsp_valid <= 1'b1;
                            service_error <= 1'b1;
                            state_reg <= ST_RSP;
                        end else begin
                            load_commit_count_reg <= keep_count16(load_stage_tkeep_reg);
                            load_commit_last_reg <= load_stage_tlast_reg;
                            load_commit_bank_reg <= load_index_reg[6:4];
                            load_commit_context_reg <= active_context_reg;
                            state_reg <= ST_LOAD_COMMIT;
                        end
                    end

                    ST_LOAD_COMMIT: begin
                        service_busy <= 1'b1;
                        case (load_commit_bank_reg)
                            3'd0: begin
                                for (i = 0; i < 16; i = i + 1) begin
                                    if (i < load_commit_count_reg)
                                        write_context_byte(load_commit_context_reg,
                                            7'd0 + i[6:0],
                                            beat_byte(load_stage_tdata_reg, i[4:0]));
                                end
                            end
                            3'd1: begin
                                for (i = 0; i < 16; i = i + 1) begin
                                    if (i < load_commit_count_reg)
                                        write_context_byte(load_commit_context_reg,
                                            7'd16 + i[6:0],
                                            beat_byte(load_stage_tdata_reg, i[4:0]));
                                end
                            end
                            3'd2: begin
                                for (i = 0; i < 16; i = i + 1) begin
                                    if (i < load_commit_count_reg)
                                        write_context_byte(load_commit_context_reg,
                                            7'd32 + i[6:0],
                                            beat_byte(load_stage_tdata_reg, i[4:0]));
                                end
                            end
                            3'd3: begin
                                for (i = 0; i < 16; i = i + 1) begin
                                    if (i < load_commit_count_reg)
                                        write_context_byte(load_commit_context_reg,
                                            7'd48 + i[6:0],
                                            beat_byte(load_stage_tdata_reg, i[4:0]));
                                end
                            end
                            3'd4: begin
                                for (i = 0; i < 16; i = i + 1) begin
                                    if (i < load_commit_count_reg)
                                        write_context_byte(load_commit_context_reg,
                                            7'd64 + i[6:0],
                                            beat_byte(load_stage_tdata_reg, i[4:0]));
                                end
                            end
                            3'd5: begin
                                for (i = 0; i < 16; i = i + 1) begin
                                    if (i < load_commit_count_reg)
                                        write_context_byte(load_commit_context_reg,
                                            7'd80 + i[6:0],
                                            beat_byte(load_stage_tdata_reg, i[4:0]));
                                end
                            end
                            3'd6: begin
                                for (i = 0; i < 16; i = i + 1) begin
                                    if (i < load_commit_count_reg)
                                        write_context_byte(load_commit_context_reg,
                                            7'd96 + i[6:0],
                                            beat_byte(load_stage_tdata_reg, i[4:0]));
                                end
                            end
                            default: begin
                                for (i = 0; i < 16; i = i + 1) begin
                                    if (i < load_commit_count_reg)
                                        write_context_byte(load_commit_context_reg,
                                            7'd112 + i[6:0],
                                            beat_byte(load_stage_tdata_reg, i[4:0]));
                                end
                            end
                        endcase
                        load_index_reg <= load_index_reg + {2'b0, load_commit_count_reg};
                        input_rem_reg <= input_rem_reg - {27'd0, load_commit_count_reg};
                        load_stage_tdata_reg <= 128'd0;
                        load_stage_tkeep_reg <= 16'd0;
                        load_stage_tlast_reg <= 1'b0;
                        load_commit_count_reg <= 5'd0;
                        load_commit_last_reg <= 1'b0;
                        load_commit_bank_reg <= 3'd0;
                        load_commit_context_reg <= 8'd0;
                        if (load_commit_last_reg) begin
                            finish_context_load(load_commit_context_reg, input_len_reg);
                            rsp_status <= RSP_SUCCESS;
                            rsp_valid <= 1'b1;
                            state_reg <= ST_RSP;
                        end else begin
                            s_axis_tready <= 1'b1;
                            state_reg <= ST_LOAD;
                        end
                    end

                    ST_START: begin
                        service_busy <= 1'b1;
                        if (sha_job_ready_w) begin
                            if ((sha_phase_reg == SHA_PHASE_HMAC_INNER) ||
                                (sha_phase_reg == SHA_PHASE_HMAC_OUTER)) begin
                                hmac_pad_index_reg <= 7'd0;
                                hmac_digest_index_reg <= 7'd0;
                                hmac_outer_digest_reg <= 1'b0;
                                ctx_word_valid_reg <= 1'b0;
                                state_reg <= ST_CONTEXT;
                            end else if ((active_op_reg == OP_HMAC) ||
                                (active_op_reg == OP_EXTRACT) ||
                                (active_op_reg == OP_EXPAND)) begin
                                state_reg <= ST_RSP;
                                rsp_status <= RSP_INTERNAL;
                                rsp_valid <= 1'b1;
                                service_error <= 1'b1;
                            end else if (input_len_reg == 32'd0) begin
                                state_reg <= ST_WAIT;
                            end else begin
                                beat_byte_count_reg <= 5'd0;
                                beat_word_rem_reg <= 5'd0;
                                beat_offset_reg <= 5'd0;
                                in_word_valid_reg <= 1'b0;
                                s_axis_tready <= 1'b1;
                                state_reg <= ST_INPUT;
                            end
                        end
                    end

                    ST_CONTEXT: begin
                        service_busy <= 1'b1;
                        if (!ctx_word_valid_reg) begin
                            if (sha_phase_reg == SHA_PHASE_HMAC_INNER) begin
                                ctx_word_data_reg <= hmac_pad_word(active_context_reg, hmac_pad_index_reg, 8'h36);
                                ctx_word_keep_reg <= 4'b1111;
                                ctx_word_last_reg <= (hmac_pad_index_reg == 7'd124) &&
                                                     (input_len_reg == 32'd0) &&
                                                     (active_op_reg != OP_EXPAND);
                                ctx_word_valid_reg <= 1'b1;
                            end else if ((sha_phase_reg == SHA_PHASE_HMAC_OUTER) && !hmac_outer_digest_reg) begin
                                ctx_word_data_reg <= hmac_pad_word(active_context_reg, hmac_pad_index_reg, 8'h5c);
                                ctx_word_keep_reg <= 4'b1111;
                                ctx_word_last_reg <= 1'b0;
                                ctx_word_valid_reg <= 1'b1;
                            end else if (sha_phase_reg == SHA_PHASE_HMAC_OUTER) begin
                                ctx_word_data_reg <= digest_word(hmac_inner_digest_reg, hmac_digest_index_reg);
                                ctx_word_keep_reg <= 4'b1111;
                                ctx_word_last_reg <= (hmac_digest_index_reg == 7'd44);
                                ctx_word_valid_reg <= 1'b1;
                            end else begin
                                ctx_word_valid_reg <= 1'b0;
                            end
                        end else if (ctx_word_accept_w) begin
                            ctx_word_valid_reg <= 1'b0;
                            if (sha_phase_reg == SHA_PHASE_HMAC_INNER) begin
                                if (hmac_pad_index_reg == 7'd124) begin
                                    if ((input_len_reg == 32'd0) && (active_op_reg == OP_EXPAND)) begin
                                        beat_byte_count_reg <= 5'd0;
                                        beat_word_rem_reg <= 5'd0;
                                        beat_offset_reg <= 5'd0;
                                        in_word_valid_reg <= 1'b0;
                                        expand_counter_pending_reg <= 1'b1;
                                        s_axis_tready <= 1'b0;
                                        state_reg <= ST_INPUT;
                                    end else if (input_len_reg == 32'd0) begin
                                        state_reg <= ST_WAIT;
                                    end else begin
                                        beat_byte_count_reg <= 5'd0;
                                        beat_word_rem_reg <= 5'd0;
                                        beat_offset_reg <= 5'd0;
                                        in_word_valid_reg <= 1'b0;
                                        s_axis_tready <= 1'b1;
                                        state_reg <= ST_INPUT;
                                    end
                                end else begin
                                    hmac_pad_index_reg <= hmac_pad_index_reg + 7'd4;
                                end
                            end else if ((sha_phase_reg == SHA_PHASE_HMAC_OUTER) && !hmac_outer_digest_reg) begin
                                if (hmac_pad_index_reg == 7'd124) begin
                                    hmac_outer_digest_reg <= 1'b1;
                                    hmac_digest_index_reg <= 7'd0;
                                end else begin
                                    hmac_pad_index_reg <= hmac_pad_index_reg + 7'd4;
                                end
                            end else if (sha_phase_reg == SHA_PHASE_HMAC_OUTER) begin
                                if (hmac_digest_index_reg == 7'd44) begin
                                    state_reg <= ST_WAIT;
                                end else begin
                                    hmac_digest_index_reg <= hmac_digest_index_reg + 7'd4;
                                end
                            end
                        end
                    end

                    ST_INPUT: begin
                        service_busy <= 1'b1;
                        if (in_word_accept_w) begin
                            in_word_valid_reg <= 1'b0;
                            if (expand_counter_pending_reg && in_word_last_reg)
                                expand_counter_pending_reg <= 1'b0;
                            if (in_word_last_reg) begin
                                state_reg <= ST_WAIT;
                                s_axis_tready <= 1'b0;
                            end else if (beat_word_rem_reg > 5'd4) begin
                                beat_offset_reg <= beat_offset_reg + 5'd4;
                                beat_word_rem_reg <= beat_word_rem_reg - 5'd4;
                            end else begin
                                beat_word_rem_reg <= 5'd0;
                                s_axis_tready <= 1'b1;
                            end
                        end else if (!in_word_valid_reg && expand_counter_pending_reg) begin
                            s_axis_tready <= 1'b0;
                            in_word_data_reg <= 32'h01000000;
                            in_word_keep_reg <= 4'b0001;
                            in_word_last_reg <= 1'b1;
                            in_word_valid_reg <= 1'b1;
                        end else if (!in_word_valid_reg && (beat_word_rem_reg != 5'd0)) begin
                            s_axis_tready <= 1'b0;
                            if ((active_op_reg == OP_EXPAND) && beat_last_reg && (beat_word_rem_reg <= 5'd4)) begin
                                case (beat_word_rem_reg)
                                    5'd1: begin
                                        in_word_data_reg <= {beat_byte(beat_data_reg, beat_offset_reg), 8'h01, 16'd0};
                                        in_word_keep_reg <= 4'b0011;
                                        in_word_last_reg <= 1'b1;
                                    end
                                    5'd2: begin
                                        in_word_data_reg <= {beat_byte(beat_data_reg, beat_offset_reg),
                                                             beat_byte(beat_data_reg, beat_offset_reg + 5'd1),
                                                             8'h01, 8'd0};
                                        in_word_keep_reg <= 4'b0111;
                                        in_word_last_reg <= 1'b1;
                                    end
                                    5'd3: begin
                                        in_word_data_reg <= {beat_byte(beat_data_reg, beat_offset_reg),
                                                             beat_byte(beat_data_reg, beat_offset_reg + 5'd1),
                                                             beat_byte(beat_data_reg, beat_offset_reg + 5'd2),
                                                             8'h01};
                                        in_word_keep_reg <= 4'b1111;
                                        in_word_last_reg <= 1'b1;
                                    end
                                    default: begin
                                        in_word_data_reg <= {beat_byte(beat_data_reg, beat_offset_reg),
                                                             beat_byte(beat_data_reg, beat_offset_reg + 5'd1),
                                                             beat_byte(beat_data_reg, beat_offset_reg + 5'd2),
                                                             beat_byte(beat_data_reg, beat_offset_reg + 5'd3)};
                                        in_word_keep_reg <= 4'b1111;
                                        in_word_last_reg <= 1'b0;
                                        expand_counter_pending_reg <= 1'b1;
                                    end
                                endcase
                            end else begin
                                in_word_data_reg <= {beat_byte(beat_data_reg, beat_offset_reg),
                                                     beat_byte(beat_data_reg, beat_offset_reg + 5'd1),
                                                     beat_byte(beat_data_reg, beat_offset_reg + 5'd2),
                                                     beat_byte(beat_data_reg, beat_offset_reg + 5'd3)};
                                in_word_keep_reg <= keep4_for_remaining({27'd0, beat_word_rem_reg});
                                in_word_last_reg <= beat_last_reg && (beat_word_rem_reg <= 5'd4);
                            end
                            in_word_valid_reg <= 1'b1;
                        end else if (!in_word_valid_reg && s_axis_tvalid && s_axis_tready) begin
                            if ((keep_count16(s_axis_tkeep) == 5'd0) ||
                                ((s_axis_tdata & ~mask_for_keep16(s_axis_tkeep)) != 128'd0) ||
                                (s_axis_tkeep != keep_for_len16(input_rem_reg)) ||
                                (s_axis_tlast != (input_rem_reg <= 32'd16))) begin
                                s_axis_tready <= 1'b0;
                                rsp_status <= RSP_MALFORMED;
                                rsp_valid <= 1'b1;
                                service_error <= 1'b1;
                                clear_pulse_reg <= 1'b1;
                                state_reg <= ST_RSP;
                            end else begin
                                beat_data_reg <= s_axis_tdata;
                                beat_keep_reg <= s_axis_tkeep;
                                beat_byte_count_reg <= keep_count16(s_axis_tkeep);
                                beat_word_rem_reg <= keep_count16(s_axis_tkeep);
                                beat_offset_reg <= 5'd0;
                                beat_last_reg <= s_axis_tlast;
                                input_rem_reg <= input_rem_reg - {27'd0, keep_count16(s_axis_tkeep)};
                                s_axis_tready <= 1'b0;
                            end
                        end
                    end

                    ST_WAIT: begin
                        service_busy <= 1'b1;
                        if ((sha_phase_reg == SHA_PHASE_HMAC_INNER) && sha_result_valid_w) begin
                            hmac_inner_digest_reg <= sha_result_digest_w;
                            sha_phase_reg <= SHA_PHASE_HMAC_OUTER;
                            state_reg <= ST_START;
                        end else if (service_result_valid_w) begin
                            result_reg <= service_result_data_w;
                            terminal_status_reg <= map_status(service_result_status_w);
                            if (map_status(service_result_status_w) == RSP_SUCCESS && output_len_reg != 32'd0) begin
                                output_sent_reg <= 32'd0;
                                state_reg <= ST_OUTPUT;
                            end else begin
                                rsp_status <= map_status(service_result_status_w);
                                rsp_output_len <= 32'd0;
                                rsp_valid <= 1'b1;
                                if (map_status(service_result_status_w) != RSP_SUCCESS)
                                    service_error <= 1'b1;
                                state_reg <= ST_RSP;
                            end
                        end
                    end

                    ST_OUTPUT: begin
                        service_busy <= 1'b1;
                        if (!m_axis_tvalid) begin
                            set_output_beat;
                        end else if (m_axis_tvalid && m_axis_tready) begin
                            if ((output_len_reg - output_sent_reg) <= 32'd16) begin
                                m_axis_tvalid <= 1'b0;
                                m_axis_tlast <= 1'b0;
                                rsp_status <= terminal_status_reg;
                                rsp_output_len <= output_len_reg;
                                rsp_valid <= 1'b1;
                                state_reg <= ST_RSP;
                            end else begin
                                output_sent_reg <= output_sent_reg + 32'd16;
                                m_axis_tvalid <= 1'b0;
                            end
                        end
                    end

                    ST_RSP: begin
                        req_ready <= 1'b0;
                        s_axis_tready <= 1'b0;
                        service_busy <= 1'b1;
                        service_quiescent <= 1'b0;
                        if (rsp_valid && rsp_ready) begin
                            rsp_valid <= 1'b0;
                            service_busy <= 1'b0;
                            if (rsp_status == RSP_SUCCESS) begin
                                state_reg <= ST_IDLE;
                            end else begin
                                state_reg <= ST_ERROR_HOLD;
                            end
                            if (abort_req) begin
                                service_quiescent <= 1'b1;
                            end
                        end
                    end

                    ST_ERROR_HOLD: begin
                        service_busy <= 1'b0;
                        req_ready <= 1'b0;
                        s_axis_tready <= 1'b0;
                        m_axis_tvalid <= 1'b0;
                        if (abort_req) begin
                            service_quiescent <= 1'b1;
                        end else begin
                            clear_pulse_reg <= 1'b1;
                            state_reg <= ST_IDLE;
                        end
                    end

                    default: begin
                        service_error <= 1'b1;
                        rsp_status <= RSP_INTERNAL;
                        rsp_valid <= 1'b1;
                        state_reg <= ST_RSP;
                    end
                endcase
            end
        end
    end

    wire unused_services_w;
    assign unused_services_w = sha_clear_ready_w ^ sha_busy_w ^ sha_done_w ^ sha_error_w ^
        beat_keep_reg[0];

endmodule
