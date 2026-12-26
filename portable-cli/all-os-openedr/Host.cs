global using System.Text.Json;
global using System.Globalization;
global using Cormier.Common.CliHost;
global using static Cormier.Common.CliHost.Portable;

return Portable.Run(args, Product.Id, "All OS OpenEDR", "all-os-openedr", Product.Commands, Product.Run);
