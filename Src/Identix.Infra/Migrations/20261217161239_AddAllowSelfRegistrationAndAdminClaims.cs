using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Identix.Infra.Migrations
{
    /// <inheritdoc />
    public partial class AddAllowSelfRegistrationAndAdminClaims : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AlterColumn<string>(
                name: "Url",
                table: "SystemEntity",
                type: "character varying(200)",
                maxLength: 200,
                nullable: false,
                defaultValue: "",
                oldClrType: typeof(string),
                oldType: "character varying(200)",
                oldMaxLength: 200,
                oldNullable: true);

            migrationBuilder.AddColumn<bool>(
                name: "AllowSelfRegistration",
                table: "AspNetRoles",
                type: "boolean",
                nullable: false,
                defaultValue: false);

            migrationBuilder.Sql(@"
                CREATE TABLE IF NOT EXISTS ""RefreshTokens"" (
                    ""Id"" uuid NOT NULL,
                    ""UserName"" text NOT NULL,
                    ""Token"" uuid NOT NULL,
                    ""ExpirationDate"" timestamp with time zone NOT NULL,
                    CONSTRAINT ""PK_RefreshTokens"" PRIMARY KEY (""Id"")
                );
            ");

            migrationBuilder.Sql(@"
                INSERT INTO ""AspNetRoleClaims"" (""RoleId"", ""ClaimType"", ""ClaimValue"")
                SELECT DISTINCT rc.""RoleId"", 'permission', new_claim.val
                FROM ""AspNetRoleClaims"" rc
                CROSS JOIN (VALUES ('AUTH:ESCREVER'), ('AUTH:EXCLUIR')) AS new_claim(val)
                WHERE rc.""ClaimType"" = 'permission'
                  AND rc.""ClaimValue"" = 'AUTH:LER'
                  AND NOT EXISTS (
                      SELECT 1 FROM ""AspNetRoleClaims"" existing
                      WHERE existing.""RoleId"" = rc.""RoleId""
                        AND existing.""ClaimType"" = 'permission'
                        AND existing.""ClaimValue"" = new_claim.val
                  );
            ");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.Sql(@"
                DELETE FROM ""AspNetRoleClaims""
                WHERE ""ClaimType"" = 'permission'
                  AND ""ClaimValue"" IN ('AUTH:ESCREVER', 'AUTH:EXCLUIR');
            ");

            migrationBuilder.DropColumn(
                name: "AllowSelfRegistration",
                table: "AspNetRoles");

            migrationBuilder.AlterColumn<string>(
                name: "Url",
                table: "SystemEntity",
                type: "character varying(200)",
                maxLength: 200,
                nullable: true,
                oldClrType: typeof(string),
                oldType: "character varying(200)",
                oldMaxLength: 200);
        }
    }
}
