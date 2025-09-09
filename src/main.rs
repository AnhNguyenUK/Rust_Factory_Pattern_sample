#[derive(Copy, Clone, Debug)]
pub enum IdType {
    SHA1_ALGO,
    SHA2_ALGO,
    RESERVE_ID,
}

impl Default for IdType {
    fn default() -> Self {
        IdType::RESERVE_ID
    }
}

pub trait Hash {
    fn hash_init(&mut self, id:IdType);
    fn hash_start(&mut self, salt: String);
    fn hash_update(&mut self, msg: String);
    fn hash_finish(&mut self, digest: &mut String);
}

#[derive(Default, Debug, Clone)]
struct HashDescTbl {
    factory_fn: Option<fn(&mut HashCtx)>,
    start_fn: Option<fn(&mut HashCtx, String)>,
    update_fn: Option<fn(&mut HashCtx, String)>,
    finish_fn: Option<fn(&mut HashCtx, &mut String)>,
}

#[derive(Debug)]
struct HashCtx {
    desc_tbl: Option<HashDescTbl>,
    algo_id: IdType,
    salt: String,
    msg: String,
    digest: String,
}

impl Default for HashCtx {
    fn default() -> Self {
        HashCtx {
            desc_tbl: None,
            algo_id: IdType::RESERVE_ID,
            salt: String::from(""),
            msg: String::from(""),
            digest: String::from(""),
        }
    }
}

impl Hash for HashCtx {
    fn hash_init(&mut self, id:IdType) {
        self.algo_id = id;
        let mut tmp_desc_tbl = HashDescTbl{
            factory_fn: None,
            start_fn: None,
            update_fn: None,
            finish_fn: None,
        };
        match id {
            IdType::SHA1_ALGO => {
                tmp_desc_tbl.factory_fn = Some(sha1_init);
                tmp_desc_tbl.start_fn = Some(sha1_start);
                tmp_desc_tbl.update_fn = Some(sha1_update);
                tmp_desc_tbl.finish_fn = Some(sha1_finish);
            },
            IdType::SHA2_ALGO => { 
                tmp_desc_tbl.factory_fn = Some(sha2_init);
                tmp_desc_tbl.start_fn = Some(sha2_start);
                tmp_desc_tbl.update_fn = Some(sha2_update);
                tmp_desc_tbl.finish_fn = Some(sha2_finish);
            },
            _ => {
                println!("{}",String::from("Default"));
            },
        }
        self.desc_tbl = Some(tmp_desc_tbl);
        (self.desc_tbl.clone().unwrap().factory_fn.unwrap())(self);
    }

    fn hash_start(&mut self, salt: String) {
        (self.desc_tbl.clone().unwrap().start_fn.unwrap())(self, salt.clone());
        self.salt = salt.clone();
    }

    fn hash_update(&mut self, msg: String) {
        (self.desc_tbl.clone().unwrap().update_fn.unwrap())(self, msg.clone());
        self.msg = msg.clone();
    }

    fn hash_finish(&mut self, digest: &mut String) {
        (self.desc_tbl.clone().unwrap().finish_fn.unwrap())(self, digest);
        self.digest = digest.clone();
    }
}

fn sha1_init<T: Hash>(_item: &mut T) {
    println!("Sha1 init success");
}

fn sha2_init<T:Hash>(_item: &mut T) {
    println!("Sha2 init success");
}

fn sha1_start<T: Hash>(_item: &mut T, salt: String) {
    println!("Sha1 Start success with {}", salt);
}

fn sha2_start<T: Hash>(_item: &mut T, salt: String) {
    println!("Sha2 start success with {}", salt);
}

fn sha1_update<T: Hash>(_item: &mut T, msg: String) {
    println!("Sha1 update with {}", msg);
}

fn sha2_update<T: Hash>(_item: &mut T, msg: String) {
    println!("Sha2 update with {}", msg);
}

fn sha1_finish<T: Hash>(_item: &mut T, digest: &mut String) {
    digest.push_str(" - modified by SHA1");
}

fn sha2_finish<T: Hash>(_item: &mut T, digest: &mut String) {   
    digest.push_str(" - modified by SHA2");
}

fn main() {
    let mut ctx = HashCtx::default();
    let mut buffer = String::from("This is the initial value for buffer");

    ctx.hash_init(IdType::SHA2_ALGO);
    ctx.hash_start(String::from("This is the salt for SHA2"));
    ctx.hash_update(String::from("This is the message for SHA2"));
    ctx.hash_finish(&mut buffer);

    println!("{ctx:?}");

    ctx.hash_init(IdType::SHA1_ALGO);
    ctx.hash_start(String::from("This is the salt for SHA1"));
    ctx.hash_update(String::from("This is the message for SHA1"));
    ctx.hash_finish(&mut buffer);
    
    println!("{ctx:?}");
}
