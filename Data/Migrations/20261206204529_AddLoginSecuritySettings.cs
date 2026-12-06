using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace CYBP.Data.Migrations
{
    /// <inheritdoc />
    public partial class AddLoginSecuritySettings : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "LoginSecuritySettings",
                columns: table => new
                {
                    Id = table.Column<int>(type: "int", nullable: false)
                        .Annotation("SqlServer:Identity", "1, 1"),
                    MaxFailedLoginAttempts = table.Column<int>(type: "int", nullable: false),
                    LockoutDurationMinutes = table.Column<int>(type: "int", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_LoginSecuritySettings", x => x.Id);
                });

            migrationBuilder.InsertData(
                table: "LoginSecuritySettings",
                columns: new[] { "Id", "LockoutDurationMinutes", "MaxFailedLoginAttempts" },
                values: new object[] { 1, 15, 5 });
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "LoginSecuritySettings");
        }
    }
}
