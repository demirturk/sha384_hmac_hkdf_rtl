`timescale 1ns/1ps
module sha384_matched_ctrl (
    input        clk,
    input        rst_n,
    input        start,
    input        init,
    input        accept_fire,
    input        accept_last,
    input        block_full,
    input        pad_error,
    input        final_block_pending,
    input        need_second_pad_block,
    input        round_is_last,
    input        finish_req,
    output reg   in_ready,
    output reg   core_init,
    output reg   pad_prep_en,
    output reg   compress_init_en,
    output reg   round_fire,
    output reg   state_acc_en,
    output reg   load_second_pad_block,
    output reg   digest_commit,
    output reg   busy,
    output reg   done,
    output reg   error,
    output reg [3:0] state_dbg
);

    localparam ST_IDLE          = 4'd0;
    localparam ST_INIT          = 4'd1;
    localparam ST_ACCEPT        = 4'd2;
    localparam ST_PAD_PREP      = 4'd3;
    localparam ST_COMPRESS_INIT = 4'd4;
    localparam ST_ROUND_RUN     = 4'd5;
    localparam ST_ROUND_ACC     = 4'd6;
    localparam ST_FINALIZE      = 4'd7;
    localparam ST_DONE          = 4'd8;
    localparam ST_ERR           = 4'd9;

    reg [3:0] state_reg;
    reg [3:0] state_nxt;

    always @(*) begin
        state_nxt = state_reg;
        case (state_reg)
            ST_IDLE: begin
                if (start && init) begin
                    state_nxt = ST_INIT;
                end
            end
            ST_INIT: begin
                state_nxt = ST_ACCEPT;
            end
            ST_ACCEPT: begin
                if (accept_fire) begin
                    if (accept_last) begin
                        state_nxt = ST_PAD_PREP;
                    end else if (block_full) begin
                        state_nxt = ST_COMPRESS_INIT;
                    end
                end else if (finish_req) begin
                    state_nxt = ST_PAD_PREP;
                end
            end
            ST_PAD_PREP: begin
                if (pad_error) begin
                    state_nxt = ST_ERR;
                end else begin
                    state_nxt = ST_COMPRESS_INIT;
                end
            end
            ST_COMPRESS_INIT: begin
                state_nxt = ST_ROUND_RUN;
            end
            ST_ROUND_RUN: begin
                if (round_is_last) begin
                    state_nxt = ST_ROUND_ACC;
                end
            end
            ST_ROUND_ACC: begin
                if (final_block_pending) begin
                    if (need_second_pad_block) begin
                        state_nxt = ST_COMPRESS_INIT;
                    end else begin
                        state_nxt = ST_FINALIZE;
                    end
                end else begin
                    state_nxt = ST_ACCEPT;
                end
            end
            ST_FINALIZE: begin
                state_nxt = ST_DONE;
            end
            ST_DONE: begin
                if (start && init) begin
                    state_nxt = ST_INIT;
                end
            end
            ST_ERR: begin
                if (start && init) begin
                    state_nxt = ST_INIT;
                end
            end
            default: begin
                state_nxt = ST_ERR;
            end
        endcase
    end

    always @(*) begin
        in_ready               = 1'b0;
        core_init              = 1'b0;
        pad_prep_en            = 1'b0;
        compress_init_en       = 1'b0;
        round_fire             = 1'b0;
        state_acc_en           = 1'b0;
        load_second_pad_block  = 1'b0;
        digest_commit          = 1'b0;
        busy                   = 1'b0;
        done                   = 1'b0;
        error                  = 1'b0;
        state_dbg              = state_reg;

        case (state_reg)
            ST_IDLE: begin
                busy = 1'b0;
            end
            ST_INIT: begin
                busy      = 1'b1;
                core_init = 1'b1;
            end
            ST_ACCEPT: begin
                busy     = 1'b1;
                in_ready = 1'b1;
            end
            ST_PAD_PREP: begin
                busy        = 1'b1;
                pad_prep_en = 1'b1;
            end
            ST_COMPRESS_INIT: begin
                busy              = 1'b1;
                compress_init_en  = 1'b1;
            end
            ST_ROUND_RUN: begin
                busy       = 1'b1;
                round_fire = 1'b1;
            end
            ST_ROUND_ACC: begin
                busy                = 1'b1;
                state_acc_en        = 1'b1;
                load_second_pad_block = final_block_pending && need_second_pad_block;
            end
            ST_FINALIZE: begin
                busy          = 1'b0;
                done          = 1'b1;
                digest_commit = 1'b1;
            end
            ST_DONE: begin
                busy = 1'b0;
                done = 1'b1;
            end
            ST_ERR: begin
                busy  = 1'b0;
                error = 1'b1;
            end
            default: begin
                busy  = 1'b0;
                error = 1'b1;
            end
        endcase
    end

    always @(posedge clk) begin
        if (!rst_n) begin
            state_reg <= ST_IDLE;
        end else begin
            state_reg <= state_nxt;
        end
    end
endmodule
