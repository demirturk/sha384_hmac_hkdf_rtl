`timescale 1ns/1ps

`include "sha384_service_defs.vh"

// Reusable area-oriented SHA384/HMAC/HKDF service. One registered AXIS relay
// is serialized directly into the SHA service; ipad, opad, and the HKDF
// counter are generated sequentially. Context bytes use one synchronous RAM.
module sha384_hmac_hkdf_area_service #(
    parameter integer CONTEXT_COUNT = 4,
    parameter integer MAX_INPUT_BYTES = 1024
) (
    input wire clk,input wire rst_n,
    input wire req_valid,output reg req_ready,
    input wire [1:0] req_op_class,input wire [5:0] req_opcode,
    input wire [7:0] req_context_id,input wire [31:0] req_input_len,
    input wire [31:0] req_output_len,input wire [31:0] req_aux_len,
    input wire [15:0] req_flags,
    input wire [127:0] s_axis_tdata,input wire [15:0] s_axis_tkeep,
    input wire s_axis_tvalid,output reg s_axis_tready,
    input wire s_axis_tlast,
    output reg [127:0] m_axis_tdata,output reg [15:0] m_axis_tkeep,
    output reg m_axis_tvalid,input wire m_axis_tready,
    output reg m_axis_tlast,
    output reg rsp_valid,input wire rsp_ready,
    output reg [2:0] rsp_status,output reg [7:0] rsp_context_id,
    output reg [31:0] rsp_output_len,
    input wire abort_req,output reg service_busy,
    output reg service_quiescent,output reg service_error
);
    localparam [4:0] ST_IDLE=0,ST_CTX_RECV=1,ST_SHA_CLEAR=2,
        ST_PREFIX_ADDR=3,ST_PREFIX_FETCH=4,ST_PREFIX_SEND=5,
        ST_STREAM_INPUT=6,ST_COUNTER_SEND=7,ST_SHA_START=8,
        ST_SHA_WAIT=9,ST_OUTER_CLEAR=10,ST_DIGEST_SEND=11,
        ST_OUTPUT=12,ST_RSP=13,ST_CTX_VALIDATE=14,
        ST_STREAM_VALIDATE=15;
    localparam [2:0] OP_NONE=0,OP_SHA=1,OP_HMAC=2,OP_EXTRACT=3,
        OP_EXPAND=4;
    localparam [1:0] HASH_DIRECT=0,HASH_INNER=1,HASH_OUTER=2;
    localparam [2:0] RSP_SUCCESS=0,RSP_UNSUP=1,RSP_MAL=2,RSP_ABORT=4;

    reg [4:0] state_reg;
    reg [2:0] active_op_reg;
    reg [1:0] hash_phase_reg;
    reg [7:0] active_context_reg;
    reg [31:0] input_len_reg,output_len_reg,input_received_reg;
    reg [31:0] input_remaining_reg;
    reg [31:0] out_sent_reg;
    reg [383:0] inner_digest_reg,result_reg;

    // Valid/length metadata invalidates a context without bulk-clearing RAM.
    (* ram_style = "block" *) reg [7:0] context_mem [0:511];
    reg [8:0] context_read_addr_reg;
    reg [7:0] context_read_data_reg;
    reg [7:0] ctx_len0_reg,ctx_len1_reg,ctx_len2_reg,ctx_len3_reg;
    reg ctx_valid0_reg,ctx_valid1_reg,ctx_valid2_reg,ctx_valid3_reg;

    // One physical beat is captured, then consumed one byte per cycle.
    reg [127:0] relay_data_reg;
    reg [15:0] relay_keep_reg;
    reg [15:0] relay_expected_keep_reg;
    reg relay_expected_last_reg;
    reg [4:0] relay_count_reg,relay_index_reg;
    reg relay_last_reg,relay_valid_reg;
    reg [31:0] relay_start_index_reg;

    reg [7:0] prefix_index_reg,prefix_pad_reg;
    reg prefix_outer_reg,prefix_use_key_reg;
    reg [5:0] digest_index_reg;

    reg sha_clear_reg,sha_load_valid_reg,sha_load_last_reg,sha_start_reg;
    wire sha_load_ready_w,sha_busy_w,sha_done_w,sha_error_w;
    reg [7:0] sha_load_data_reg;
    reg [31:0] sha_msg_len_reg;
    wire [383:0] sha_digest_w;
    integer output_lane_index;

    sha384_area_oneshot #(
        .MAX_MSG_BYTES(MAX_INPUT_BYTES+256)
    ) u_sha (
        .clk(clk),.rst_n(rst_n),.clear(sha_clear_reg),
        .load_valid(sha_load_valid_reg),.load_ready(sha_load_ready_w),
        .load_data(sha_load_data_reg),.load_last(sha_load_last_reg),
        .msg_len(sha_msg_len_reg),.start(sha_start_reg),
        .busy(sha_busy_w),.done(sha_done_w),.error(sha_error_w),
        .digest(sha_digest_w)
    );

    function [4:0] keep_count16;
        input [15:0] value;
        begin case(value)
            16'h0001:keep_count16=1;16'h0003:keep_count16=2;
            16'h0007:keep_count16=3;16'h000f:keep_count16=4;
            16'h001f:keep_count16=5;16'h003f:keep_count16=6;
            16'h007f:keep_count16=7;16'h00ff:keep_count16=8;
            16'h01ff:keep_count16=9;16'h03ff:keep_count16=10;
            16'h07ff:keep_count16=11;16'h0fff:keep_count16=12;
            16'h1fff:keep_count16=13;16'h3fff:keep_count16=14;
            16'h7fff:keep_count16=15;16'hffff:keep_count16=16;
            default:keep_count16=0;
        endcase end
    endfunction

    function [15:0] keep_for_rem;
        input [31:0] remaining;
        begin
            if(remaining>=16)keep_for_rem=16'hffff;
            else if(remaining==0)keep_for_rem=0;
            else keep_for_rem=(16'h0001<<remaining)-1'b1;
        end
    endfunction

    function [8:0] context_base;
        input [7:0] context_id;
        begin case(context_id[1:0])
            0:context_base=9'd0;1:context_base=9'd128;
            2:context_base=9'd256;default:context_base=9'd384;
        endcase end
    endfunction

    function context_valid;
        input [7:0] context_id;
        begin
            case(context_id[1:0])
                0:context_valid=ctx_valid0_reg;
                1:context_valid=ctx_valid1_reg;
                2:context_valid=ctx_valid2_reg;
                default:context_valid=ctx_valid3_reg;
            endcase
            if(context_id>=CONTEXT_COUNT)context_valid=0;
        end
    endfunction

    function [7:0] context_length;
        input [7:0] context_id;
        begin case(context_id[1:0])
            0:context_length=ctx_len0_reg;1:context_length=ctx_len1_reg;
            2:context_length=ctx_len2_reg;default:context_length=ctx_len3_reg;
        endcase end
    endfunction

    function [7:0] digest_byte;
        input [383:0] value;input [5:0] index_value;
        begin digest_byte=value[383-(index_value*8) -:8];end
    endfunction

    task invalidate_context;
        input [7:0] context_id;
        begin case(context_id[1:0])
            0:begin ctx_len0_reg<=0;ctx_valid0_reg<=0;end
            1:begin ctx_len1_reg<=0;ctx_valid1_reg<=0;end
            2:begin ctx_len2_reg<=0;ctx_valid2_reg<=0;end
            default:begin ctx_len3_reg<=0;ctx_valid3_reg<=0;end
        endcase end
    endtask

    task finish_context;
        input [7:0] context_id;input [7:0] length_value;
        begin case(context_id[1:0])
            0:begin ctx_len0_reg<=length_value;ctx_valid0_reg<=1;end
            1:begin ctx_len1_reg<=length_value;ctx_valid1_reg<=1;end
            2:begin ctx_len2_reg<=length_value;ctx_valid2_reg<=1;end
            default:begin ctx_len3_reg<=length_value;ctx_valid3_reg<=1;end
        endcase end
    endtask

    task emit_result;
        reg [31:0] remaining,absolute_index;
        reg [127:0] output_beat;
        begin
            remaining=output_len_reg-out_sent_reg;output_beat=0;
            for(output_lane_index=0;output_lane_index<16;
                output_lane_index=output_lane_index+1) begin
                if(output_lane_index<remaining) begin
                    absolute_index=out_sent_reg+output_lane_index;
                    output_beat[output_lane_index*8 +:8]=
                        digest_byte(result_reg,absolute_index[5:0]);
                end
            end
            m_axis_tdata<=output_beat;m_axis_tkeep<=keep_for_rem(remaining);
            m_axis_tlast<=(remaining<=16);m_axis_tvalid<=1;
        end
    endtask

    wire [4:0] accepted_bytes_w=keep_count16(s_axis_tkeep);
    wire relay_shape_ok_w=(relay_count_reg!=0)&&
        (relay_keep_reg==relay_expected_keep_reg)&&
        (relay_last_reg==relay_expected_last_reg);

    // Dedicated synchronous read port. The main FSM owns the single write port.
    always @(posedge clk) begin
        if(!rst_n)context_read_data_reg<=0;
        else context_read_data_reg<=context_mem[context_read_addr_reg];
    end

    always @(posedge clk) begin
        if(!rst_n) begin
            state_reg<=ST_IDLE;active_op_reg<=OP_NONE;
            hash_phase_reg<=HASH_DIRECT;active_context_reg<=0;
            input_len_reg<=0;output_len_reg<=0;input_received_reg<=0;
            input_remaining_reg<=0;
            out_sent_reg<=0;inner_digest_reg<=0;result_reg<=0;
            context_read_addr_reg<=0;ctx_len0_reg<=0;ctx_len1_reg<=0;
            ctx_len2_reg<=0;ctx_len3_reg<=0;ctx_valid0_reg<=0;
            ctx_valid1_reg<=0;ctx_valid2_reg<=0;ctx_valid3_reg<=0;
            relay_data_reg<=0;relay_keep_reg<=0;relay_expected_keep_reg<=0;
            relay_expected_last_reg<=0;
            relay_count_reg<=0;relay_index_reg<=0;
            relay_last_reg<=0;relay_valid_reg<=0;relay_start_index_reg<=0;
            prefix_index_reg<=0;prefix_pad_reg<=0;prefix_outer_reg<=0;
            prefix_use_key_reg<=0;digest_index_reg<=0;
            sha_clear_reg<=0;sha_load_valid_reg<=0;sha_load_data_reg<=0;
            sha_load_last_reg<=0;sha_msg_len_reg<=0;sha_start_reg<=0;
            req_ready<=0;s_axis_tready<=0;m_axis_tdata<=0;
            m_axis_tkeep<=0;m_axis_tvalid<=0;m_axis_tlast<=0;
            rsp_valid<=0;rsp_status<=RSP_SUCCESS;rsp_context_id<=0;
            rsp_output_len<=0;service_busy<=0;service_quiescent<=0;service_error<=0;

        end else begin
            sha_clear_reg<=0;sha_start_reg<=0;sha_load_valid_reg<=0;
            sha_load_last_reg<=0;
            if(abort_req&&(state_reg!=ST_IDLE)&&(state_reg!=ST_RSP)) begin
                sha_clear_reg<=1;req_ready<=0;s_axis_tready<=0;
                relay_valid_reg<=0;relay_data_reg<=0;relay_keep_reg<=0;
                relay_expected_keep_reg<=0;relay_expected_last_reg<=0;
                m_axis_tvalid<=0;
                result_reg<=0;inner_digest_reg<=0;rsp_status<=RSP_ABORT;
                rsp_output_len<=0;rsp_valid<=1;service_busy<=1;state_reg<=ST_RSP;
            end else case(state_reg)
                ST_IDLE:begin
                    req_ready<=!abort_req;s_axis_tready<=0;
                    m_axis_tvalid<=0;rsp_valid<=0;service_busy<=0;
                    service_quiescent<=abort_req;service_error<=0;
                    relay_valid_reg<=0;relay_data_reg<=0;relay_keep_reg<=0;
                    relay_expected_keep_reg<=0;relay_expected_last_reg<=0;
                    inner_digest_reg<=0;result_reg<=0;
                    if(req_valid&&req_ready) begin
                        req_ready<=0;service_busy<=1;service_quiescent<=0;
                        active_context_reg<=req_context_id;
                        input_len_reg<=req_input_len;output_len_reg<=req_output_len;
                        input_received_reg<=0;input_remaining_reg<=req_input_len;
                        out_sent_reg<=0;
                        rsp_context_id<=req_context_id;
                        if((req_aux_len!=0)||(req_flags!=0)||
                           (req_context_id>=CONTEXT_COUNT)) begin
                            rsp_status<=RSP_UNSUP;rsp_output_len<=0;
                            rsp_valid<=1;state_reg<=ST_RSP;
                        end else if((req_op_class==`SHA384_CLASS_CONTEXT)&&
                                    (req_opcode==`SHA384_OP_CONTEXT_LOAD)) begin
                            if((req_input_len>128)||(req_output_len!=0)) begin
                                rsp_status<=RSP_MAL;rsp_output_len<=0;
                                rsp_valid<=1;service_error<=1;state_reg<=ST_RSP;
                            end else if(req_input_len==0) begin
                                finish_context(req_context_id,0);
                                rsp_status<=RSP_SUCCESS;rsp_output_len<=0;
                                rsp_valid<=1;state_reg<=ST_RSP;
                            end else begin
                                invalidate_context(req_context_id);
                                s_axis_tready<=1;state_reg<=ST_CTX_RECV;
                            end
                        end else if((req_op_class==`SHA384_CLASS_CONTEXT)&&
                                    (req_opcode==`SHA384_OP_CONTEXT_CLEAR)) begin
                            invalidate_context(req_context_id);
                            rsp_status<=RSP_SUCCESS;rsp_output_len<=0;
                            rsp_valid<=1;state_reg<=ST_RSP;
                        end else if((req_op_class==`SHA384_CLASS_CRYPTO)&&
                                    (req_opcode==`SHA384_OP_HASH)) begin
                            active_op_reg<=OP_SHA;hash_phase_reg<=HASH_DIRECT;
                            if((req_output_len!=48)||
                               (req_input_len>MAX_INPUT_BYTES)) begin
                                rsp_status<=RSP_UNSUP;rsp_output_len<=0;
                                rsp_valid<=1;state_reg<=ST_RSP;
                            end else state_reg<=ST_SHA_CLEAR;
                        end else if((req_op_class==`SHA384_CLASS_CRYPTO)&&
                                    ((req_opcode==`SHA384_OP_HMAC)||
                                     (req_opcode==`SHA384_OP_HKDF_EXTRACT))) begin
                            if(req_opcode==`SHA384_OP_HMAC)active_op_reg<=OP_HMAC;
                            else active_op_reg<=OP_EXTRACT;
                            hash_phase_reg<=HASH_INNER;
                            if((req_output_len!=48)||
                               !context_valid(req_context_id)||
                               (req_input_len>MAX_INPUT_BYTES)) begin
                                rsp_status<=RSP_UNSUP;rsp_output_len<=0;
                                rsp_valid<=1;state_reg<=ST_RSP;
                            end else state_reg<=ST_SHA_CLEAR;
                        end else if((req_op_class==`SHA384_CLASS_CRYPTO)&&
                                    (req_opcode==`SHA384_OP_HKDF_EXPAND_BLOCK)) begin
                            active_op_reg<=OP_EXPAND;hash_phase_reg<=HASH_INNER;
                            if((req_output_len==0)||(req_output_len>48)||
                               !context_valid(req_context_id)||
                               (context_length(req_context_id)!=48)||
                               (req_input_len>MAX_INPUT_BYTES)) begin
                                rsp_status<=RSP_UNSUP;rsp_output_len<=0;
                                rsp_valid<=1;state_reg<=ST_RSP;
                            end else state_reg<=ST_SHA_CLEAR;
                        end else begin
                            rsp_status<=RSP_UNSUP;rsp_output_len<=0;
                            rsp_valid<=1;state_reg<=ST_RSP;
                        end
                    end
                end

                ST_CTX_RECV:begin
                    if(s_axis_tvalid&&s_axis_tready) begin
                        s_axis_tready<=0;
                        relay_data_reg<=s_axis_tdata;
                        relay_keep_reg<=s_axis_tkeep;
                        relay_expected_keep_reg<=keep_for_rem(input_remaining_reg);
                        relay_expected_last_reg<=(input_remaining_reg<=16);
                        relay_count_reg<=accepted_bytes_w;relay_index_reg<=0;
                        relay_last_reg<=s_axis_tlast;
                        relay_start_index_reg<=input_received_reg;
                        state_reg<=ST_CTX_VALIDATE;
                    end
                    if(relay_valid_reg) begin
                        context_mem[context_base(active_context_reg)+
                                    relay_start_index_reg[6:0]+
                                    relay_index_reg]<=
                            relay_data_reg[relay_index_reg*8 +:8];
                        if(relay_index_reg+1'b1==relay_count_reg) begin
                            relay_valid_reg<=0;relay_data_reg<=0;relay_index_reg<=0;
                            if(relay_last_reg) begin
                                finish_context(active_context_reg,input_len_reg[7:0]);
                                rsp_status<=RSP_SUCCESS;rsp_output_len<=0;
                                rsp_valid<=1;state_reg<=ST_RSP;
                            end else s_axis_tready<=1;
                        end else relay_index_reg<=relay_index_reg+1'b1;
                    end
                end
                ST_CTX_VALIDATE:begin
                    if(!relay_shape_ok_w) begin
                        relay_data_reg<=0;relay_keep_reg<=0;relay_count_reg<=0;
                        relay_last_reg<=0;rsp_status<=RSP_MAL;
                        rsp_output_len<=0;rsp_valid<=1;service_error<=1;
                        state_reg<=ST_RSP;
                    end else begin
                        relay_valid_reg<=1;
                        input_received_reg<=input_received_reg+relay_count_reg;
                        input_remaining_reg<=input_remaining_reg-relay_count_reg;
                        state_reg<=ST_CTX_RECV;
                    end
                end

                ST_SHA_CLEAR:begin
                    sha_clear_reg<=1;
                    if(active_op_reg==OP_SHA) begin
                        sha_msg_len_reg<=input_len_reg;hash_phase_reg<=HASH_DIRECT;
                        if(input_len_reg==0)state_reg<=ST_SHA_START;
                        else begin s_axis_tready<=1;state_reg<=ST_STREAM_INPUT;end
                    end else begin
                        sha_msg_len_reg<=128+input_len_reg+
                            ((active_op_reg==OP_EXPAND)?1:0);
                        hash_phase_reg<=HASH_INNER;prefix_index_reg<=0;
                        prefix_pad_reg<=8'h36;prefix_outer_reg<=0;
                        state_reg<=ST_PREFIX_ADDR;
                    end
                end

                ST_PREFIX_ADDR:begin
                    context_read_addr_reg<=context_base(active_context_reg)+
                                           prefix_index_reg;
                    prefix_use_key_reg<=prefix_index_reg<
                                        context_length(active_context_reg);
                    state_reg<=ST_PREFIX_FETCH;
                end
                ST_PREFIX_FETCH:state_reg<=ST_PREFIX_SEND;
                ST_PREFIX_SEND:if(sha_load_ready_w) begin
                    sha_load_valid_reg<=1;
                    sha_load_data_reg<=(prefix_use_key_reg?
                        context_read_data_reg:8'd0)^prefix_pad_reg;
                    sha_load_last_reg<=!prefix_outer_reg&&
                        (prefix_index_reg==127)&&(input_len_reg==0)&&
                        (active_op_reg!=OP_EXPAND);
                    if(prefix_index_reg==127) begin
                        prefix_index_reg<=0;
                        if(prefix_outer_reg) begin
                            digest_index_reg<=0;state_reg<=ST_DIGEST_SEND;
                        end else if(input_len_reg!=0) begin
                            s_axis_tready<=1;state_reg<=ST_STREAM_INPUT;
                        end else if(active_op_reg==OP_EXPAND)
                            state_reg<=ST_COUNTER_SEND;
                        else state_reg<=ST_SHA_START;
                    end else begin
                        prefix_index_reg<=prefix_index_reg+1'b1;
                        state_reg<=ST_PREFIX_ADDR;
                    end
                end

                ST_STREAM_INPUT:begin
                    if(s_axis_tvalid&&s_axis_tready) begin
                        s_axis_tready<=0;
                        relay_data_reg<=s_axis_tdata;
                        relay_keep_reg<=s_axis_tkeep;
                        relay_expected_keep_reg<=keep_for_rem(input_remaining_reg);
                        relay_expected_last_reg<=(input_remaining_reg<=16);
                        relay_count_reg<=accepted_bytes_w;relay_index_reg<=0;
                        relay_last_reg<=s_axis_tlast;
                        state_reg<=ST_STREAM_VALIDATE;
                    end
                    if(relay_valid_reg&&sha_load_ready_w) begin
                        sha_load_valid_reg<=1;
                        sha_load_data_reg<=relay_data_reg[relay_index_reg*8 +:8];
                        sha_load_last_reg<=relay_last_reg&&
                            (relay_index_reg+1'b1==relay_count_reg)&&
                            (active_op_reg!=OP_EXPAND);
                        if(relay_index_reg+1'b1==relay_count_reg) begin
                            relay_valid_reg<=0;relay_data_reg<=0;relay_index_reg<=0;
                            if(relay_last_reg) begin
                                s_axis_tready<=0;
                                if(active_op_reg==OP_EXPAND)
                                    state_reg<=ST_COUNTER_SEND;
                                else state_reg<=ST_SHA_START;
                            end else s_axis_tready<=1;
                        end else relay_index_reg<=relay_index_reg+1'b1;
                    end
                end
                ST_STREAM_VALIDATE:begin
                    if(!relay_shape_ok_w) begin
                        sha_clear_reg<=1;relay_data_reg<=0;relay_keep_reg<=0;
                        relay_count_reg<=0;relay_last_reg<=0;
                        rsp_status<=RSP_MAL;rsp_output_len<=0;
                        rsp_valid<=1;service_error<=1;state_reg<=ST_RSP;
                    end else begin
                        relay_valid_reg<=1;
                        input_received_reg<=input_received_reg+relay_count_reg;
                        input_remaining_reg<=input_remaining_reg-relay_count_reg;
                        state_reg<=ST_STREAM_INPUT;
                    end
                end

                ST_COUNTER_SEND:if(sha_load_ready_w) begin
                    sha_load_valid_reg<=1;sha_load_data_reg<=8'h01;
                    sha_load_last_reg<=1;state_reg<=ST_SHA_START;
                end
                ST_SHA_START:begin sha_start_reg<=1;state_reg<=ST_SHA_WAIT;end
                ST_SHA_WAIT:if(sha_done_w) begin
                    if(sha_error_w) begin
                        rsp_status<=RSP_MAL;rsp_output_len<=0;rsp_valid<=1;
                        service_error<=1;state_reg<=ST_RSP;
                    end else if(hash_phase_reg==HASH_INNER) begin
                        inner_digest_reg<=sha_digest_w;state_reg<=ST_OUTER_CLEAR;
                    end else begin
                        result_reg<=sha_digest_w;out_sent_reg<=0;
                        state_reg<=ST_OUTPUT;
                    end
                end
                ST_OUTER_CLEAR:begin
                    sha_clear_reg<=1;sha_msg_len_reg<=176;
                    hash_phase_reg<=HASH_OUTER;prefix_index_reg<=0;
                    prefix_pad_reg<=8'h5c;prefix_outer_reg<=1;
                    state_reg<=ST_PREFIX_ADDR;
                end
                ST_DIGEST_SEND:if(sha_load_ready_w) begin
                    sha_load_valid_reg<=1;
                    sha_load_data_reg<=digest_byte(inner_digest_reg,digest_index_reg);
                    sha_load_last_reg<=(digest_index_reg==47);
                    if(digest_index_reg==47) begin
                        digest_index_reg<=0;state_reg<=ST_SHA_START;
                    end else digest_index_reg<=digest_index_reg+1'b1;
                end
                ST_OUTPUT:begin
                    if(!m_axis_tvalid)emit_result;
                    else if(m_axis_tvalid&&m_axis_tready) begin
                        if(m_axis_tlast) begin
                            m_axis_tvalid<=0;result_reg<=0;inner_digest_reg<=0;
                            rsp_status<=RSP_SUCCESS;
                            rsp_output_len<=output_len_reg;rsp_valid<=1;
                            state_reg<=ST_RSP;
                        end else begin
                            out_sent_reg<=out_sent_reg+16;m_axis_tvalid<=0;
                        end
                    end
                end
                ST_RSP:begin
                    req_ready<=0;s_axis_tready<=0;service_busy<=1;
                    if(rsp_valid&&rsp_ready) begin
                        rsp_valid<=0;service_busy<=0;state_reg<=ST_IDLE;
                    end
                end
                default:begin
                    sha_clear_reg<=1;rsp_status<=RSP_MAL;rsp_output_len<=0;
                    rsp_valid<=1;service_error<=1;state_reg<=ST_RSP;
                end
            endcase
        end
    end

    wire unused_sha_busy;
    assign unused_sha_busy=sha_busy_w;
endmodule
