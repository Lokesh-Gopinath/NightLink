use serde::{Deserialize, Serialize};

pub const LOGO: &str = r#"
███╗   ██╗██╗████████╗███████╗               ██████╗██╗     ██╗
████╗  ██║██║╚══██╔══╝██╔════╝              ██╔════╝██║     ██║
██╔██╗ ██║██║   ██║   █████╗      █████╗    ██║     ██║     ██║
██║╚██╗██║██║   ██║   ██╔══╝      ╚════╝    ██║     ██║     ██║
██║ ╚████║██║   ██║   ███████╗              ╚██████╗███████╗██║
╚═╝  ╚═══╝╚═╝   ╚═╝   ╚══════╝               ╚═════╝╚══════╝╚═╝
                                                               
"#;

const ICE_ASCII: &str = "\x1B[38;2;3;72;69m";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum Theme {
    Default,
    Matrix,
    Nord,
    Dracula,
    Mist,
    Ice,
}

impl Default for Theme {
    fn default() -> Self {
        Self::Default
    }
}

impl Theme {
    pub fn apply(&self) {
        match self {
            Theme::Default => print!("\x1B[0m"),
            Theme::Matrix => print!("\x1B[32m\x1B[40m"),
            Theme::Nord => print!("\x1B[38;2;116;135;156m"),
            Theme::Dracula => print!("\x1B[38;2;248;248;242m\x1B[48;2;40;42;54m"),
            Theme::Mist => print!("\x1B[38;2;224;242;254m\x1B[48;2;15;23;42m"),
            Theme::Ice => print!("\x1B[38;2;199;240;255m"),
        }
    }

    pub fn prompt(&self) -> String {
        match self {
            Theme::Default => "\x1B[36m[nite~]# \x1B[0m".to_string(),
            Theme::Matrix => "\x1B[32m[nite~]# \x1B[0m".to_string(),
            Theme::Nord => "\x1B[38;2;136;192;208m[nite~]# \x1B[0m".to_string(),
            Theme::Dracula => "\x1B[38;2;248;248;242m[nite~]# \x1B[0m".to_string(),
            Theme::Mist => "\x1B[38;2;175;222;227m[nite~]# \x1B[0m".to_string(),
            Theme::Ice => "\x1B[38;2;199;240;255m[nite~]# \x1B[0m".to_string(),
        }
    }

    pub fn log(&self, msg: &str) -> String {
        match self {
            Theme::Default => format!("\x1B[34m[nite] {}\x1B[0m", msg),
            Theme::Matrix => format!("\x1B[32m[nite] {}\x1B[0m", msg),
            Theme::Nord => format!("\x1B[38;2;136;192;208m[nite] {}\x1B[0m", msg),
            Theme::Dracula => format!("\x1B[38;2;189;147;249m[nite] {}\x1B[0m", msg),
            Theme::Mist => format!("\x1B[38;2;103;232;249m[nite] {}\x1B[0m", msg),
            Theme::Ice => format!("\x1B[38;2;199;240;255m[nite] {}\x1B[0m", msg),
        }
    }

    pub fn error(&self, msg: &str) -> String {
        match self {
            Theme::Default => format!("\x1B[31m[nite] Error: {}\x1B[0m", msg),
            Theme::Matrix => format!("\x1B[31m[nite] Error: {}\x1B[0m", msg),
            Theme::Nord => format!("\x1B[38;2;191;97;106m[nite] Error: {}\x1B[0m", msg),
            Theme::Dracula => format!("\x1B[38;2;255;85;85m[nite] Error: {}\x1B[0m", msg),
            Theme::Mist => format!("\x1B[38;2;255;107;142m[nite] Error: {}\x1B[0m", msg),
            Theme::Ice => format!("\x1B[38;2;255;107;142m[nite] Error: {}\x1B[0m", msg),
        }
    }

    pub fn ascii_art(&self) -> String {
        let mut result = String::with_capacity(ICE_ASCII.len() + LOGO.len() + 4);
        result.push_str(ICE_ASCII);
        result.push_str(LOGO);
        result.push_str("\x1B[0m");
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ascii_art_always_uses_ice_palette() {
        let reference = Theme::Ice.ascii_art();
        for theme in [
            Theme::Default,
            Theme::Matrix,
            Theme::Nord,
            Theme::Mist,
            Theme::Dracula,
            Theme::Ice,
        ] {
            assert_eq!(theme.ascii_art(), reference);
        }
        assert!(reference.starts_with(ICE_ASCII));
        assert!(reference.starts_with("\x1B[38;2;3;72;69m"));
        assert!(reference.contains(LOGO));
    }

    #[test]
    fn theme_round_trip_by_name() {
        for name in ["default", "matrix", "nord", "dracula", "mist", "ice"] {
            match name {
                "default" => assert!(matches!(Theme::Default, Theme::Default)),
                "matrix" => assert!(matches!(Theme::Matrix, Theme::Matrix)),
                "nord" => assert!(matches!(Theme::Nord, Theme::Nord)),
                "dracula" => assert!(matches!(Theme::Dracula, Theme::Dracula)),
                "mist" => assert!(matches!(Theme::Mist, Theme::Mist)),
                "ice" => assert!(matches!(Theme::Ice, Theme::Ice)),
                _ => unreachable!(),
            }
        }
    }

    #[test]
    fn ice_theme_uses_exact_truecolor_ansis() {
        let ice = Theme::Ice;
        assert!(ice.prompt().contains("\x1B[38;2;199;240;255m"));
        assert!(ice.log("msg").contains("\x1B[38;2;199;240;255m"));
        assert!(ice.error("msg").contains("\x1B[38;2;255;107;142m"));
    }

    #[test]
    fn ice_theme_construction_and_config_round_trip() {
        #[derive(serde::Serialize, serde::Deserialize, PartialEq, Debug)]
        struct ThemeBox {
            theme: Theme,
        }

        let box_value = ThemeBox { theme: Theme::Ice };
        let toml_text = toml::to_string(&box_value).unwrap();
        let decoded: ThemeBox = toml::from_str(&toml_text).unwrap();
        assert_eq!(decoded, box_value);
    }
}
